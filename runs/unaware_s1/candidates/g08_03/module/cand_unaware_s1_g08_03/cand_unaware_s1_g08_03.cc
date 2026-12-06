#include "cand_unaware_s1_g08_03.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g08_03::cand_unaware_s1_g08_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      protect_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS),
      eaf_bits(EAF_WORDS, 0ULL),
      eaf_clear_period(static_cast<uint32_t>(NUM_SET * NUM_WAY))
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g08_03::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g08_03::get_protect(long set, long way) { return protect_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_unaware_s1_g08_03::is_tight_leader(long set) const { return (set % LEADER_SPACING) == 0; }
bool cand_unaware_s1_g08_03::is_loose_leader(long set) const { return (set % LEADER_SPACING) == (LEADER_SPACING / 2); }

// Follower sets no longer re-derive their cap from a single PSEL midpoint
// comparison on every lookup (which could flip-flop whenever PSEL hovered
// near 512, occasionally misclassifying mcf/cactusADM-like follower sets
// into the tight cap). Instead the decision is a sticky 2-bit register that
// only changes when PSEL moves decisively into one of the two outer bands,
// giving a debounced, workload-committed choice.
uint8_t cand_unaware_s1_g08_03::get_cap(long set)
{
  if (is_tight_leader(set))
    return PROTECT_CAP_TIGHT;
  if (is_loose_leader(set))
    return PROTECT_CAP_LOOSE;

  if (PSEL >= PSEL_HIGH)
    follower_cap = PROTECT_CAP_LOOSE;
  else if (PSEL <= PSEL_LOW)
    follower_cap = PROTECT_CAP_TIGHT;
  // else: keep whatever follower_cap currently is (hysteresis dead-zone)

  return follower_cap;
}

void cand_unaware_s1_g08_03::train_psel(long set, uint8_t hit)
{
  // Classic set-dueling: a miss in the tight-cap leader sets pushes the
  // selector toward the loose cap (tight is hurting), and a miss in the
  // loose-cap leader sets pushes toward the tight cap (loose is hurting).
  if (is_tight_leader(set)) {
    if (!hit && PSEL < PSEL_MAX)
      ++PSEL;
  } else if (is_loose_leader(set)) {
    if (!hit && PSEL > 0)
      --PSEL;
  }
}

// Evicted-Address Filter helpers.
std::size_t cand_unaware_s1_g08_03::eaf_hash(champsim::address addr) const
{
  uint64_t v = addr.to<uint64_t>();
  uint64_t h = v * 0x9E3779B97F4A7C15ULL;
  constexpr unsigned shift = 64 - 14; // log2(EAF_BITS) = 14
  return static_cast<std::size_t>(h >> shift);
}

bool cand_unaware_s1_g08_03::eaf_test(champsim::address addr) const
{
  auto idx = eaf_hash(addr);
  return (eaf_bits[idx >> 6] >> (idx & 63ULL)) & 1ULL;
}

void cand_unaware_s1_g08_03::eaf_set(champsim::address addr)
{
  auto idx = eaf_hash(addr);
  eaf_bits[idx >> 6] |= (1ULL << (idx & 63ULL));

  if (++eaf_evict_count >= eaf_clear_period) {
    std::fill(eaf_bits.begin(), eaf_bits.end(), 0ULL);
    eaf_evict_count = 0;
  }
}

// find replacement victim
//
// Builds on the parent's bounded-protection idea; the per-set grace
// threshold still comes from DRRIP-style leader/follower set dueling, but
// follower sets now resolve their cap through a hysteretic dead-zone
// (see get_cap) instead of a bare midpoint comparison, to avoid transient
// misclassification near the PSEL midpoint.
long cand_unaware_s1_g08_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto rrpv_begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto protect_begin = std::next(std::begin(protect_cnt), set * NUM_WAY);
  const uint8_t cap = get_cap(set);

  // Bounded loop: guarantees termination while allowing a protected aging
  // sweep, a fallback unprotected sweep, and a final guaranteed-progress
  // sweep.
  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(rrpv_begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        bool protected_block = current_set[w].reused && (*std::next(protect_begin, w) < cap);
        if (!protected_block) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1)
      return victim;
    if (any_at_max != -1)
      return any_at_max; // all maxRRPV candidates currently protected; must still evict one

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(rrpv_begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1; // safety: force progress if something unexpected happened

    bool progressed = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      bool protected_block = current_set[w].reused && (*std::next(protect_begin, w) < cap);
      if (!protected_block) {
        *std::next(rrpv_begin, w) += delta;
        if (current_set[w].reused)
          *std::next(protect_begin, w) = 0; // just paid its exhaustion cost; start fresh
        progressed = true;
      } else {
        auto& pc = *std::next(protect_begin, w);
        if (pc < PROTECT_HARD_MAX)
          ++pc; // consume one unit of grace for this skip
      }
    }
    if (!progressed) {
      // Every block in the set is still within its protection grace: force
      // a sweep anyway and mark all as grace-exhausted so the next round
      // can make progress.
      for (long w = 0; w < NUM_WAY; ++w) {
        *std::next(rrpv_begin, w) += delta;
        *std::next(protect_begin, w) = PROTECT_HARD_MAX;
      }
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g08_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // train the set-dueling selector from the real hit/miss outcome of this
  // access (only leader sets actually move PSEL; follower sets are inert)
  train_psel(set, hit);

  // update sampler
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    // check hit
    auto match = std::find_if(s_set_begin, s_set_end, [addr = full_addr, shamt = sampler_tag_bits](auto x) {
      return x.valid && x.address.slice_upper(shamt) == addr.slice_upper(shamt);
    });
    if (match != s_set_end) {
      auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->address = full_addr;
      match->ip = ip;
      match->used = false;
    }

    // update LRU state
    match->last_used = access_count++;
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    get_protect(set, way) = 0; // real hit refreshes full protection grace
  }
}

void cand_unaware_s1_g08_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  get_protect(set, way) = 0;

  // Evicted-Address Filter check: if the block now being filled was
  // recorded as recently evicted from the LLC (but is being re-fetched
  // almost immediately, meaning the eviction was premature from the
  // L1/L2's point of view -- exactly the pattern that causes a costly
  // inclusion back-invalidation followed by a refetch round-trip), give it
  // maximal protection immediately and skip the normal SHIP-based
  // insertion decision, which could otherwise mark it as a likely-dead
  // insertion.
  bool recently_evicted = eaf_test(full_addr);
  eaf_set(victim_addr);

  if (recently_evicted) {
    get_rrpv(set, way) = 0;
    get_protect(set, way) = PROTECT_HARD_MAX;
    return;
  }

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
