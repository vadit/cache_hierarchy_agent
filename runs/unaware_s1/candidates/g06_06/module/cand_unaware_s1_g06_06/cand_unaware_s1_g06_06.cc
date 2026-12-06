#include "cand_unaware_s1_g06_06.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g06_06::cand_unaware_s1_g06_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      NUM_REGIONS((NUM_SET + LEADER_SPACING - 1) / LEADER_SPACING),
      PSEL(static_cast<std::size_t>(NUM_REGIONS), PSEL_MID),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      protect_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g06_06::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g06_06::get_protect(long set, long way) { return protect_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_unaware_s1_g06_06::is_tight_leader(long set) const { return (set % LEADER_SPACING) == 0; }
bool cand_unaware_s1_g06_06::is_loose_leader(long set) const { return (set % LEADER_SPACING) == (LEADER_SPACING / 2); }
long cand_unaware_s1_g06_06::region_of(long set) const { return set / LEADER_SPACING; }

uint8_t cand_unaware_s1_g06_06::get_cap(long set) const
{
  if (is_tight_leader(set))
    return PROTECT_CAP_TIGHT;
  if (is_loose_leader(set))
    return PROTECT_CAP_LOOSE;

  long region = region_of(set);
  uint16_t psel = PSEL.at(static_cast<std::size_t>(region));
  return (psel >= PSEL_MID) ? PROTECT_CAP_LOOSE : PROTECT_CAP_TIGHT;
}

void cand_unaware_s1_g06_06::train_psel(long set, uint8_t hit)
{
  // Classic set-dueling, but tracked independently per contiguous region of
  // sets: a miss in a region's tight-cap leader set pushes that region's
  // selector toward the loose cap, and a miss in the region's loose-cap
  // leader set pushes it toward the tight cap. Different regions (which may
  // correspond to different data structures / phases mapped into disjoint
  // sets) can therefore converge on different decisions simultaneously.
  long region = region_of(set);
  auto& psel = PSEL.at(static_cast<std::size_t>(region));
  if (is_tight_leader(set)) {
    if (!hit && psel < PSEL_MAX)
      ++psel;
  } else if (is_loose_leader(set)) {
    if (!hit && psel > 0)
      --psel;
  }
}

// find replacement victim
//
// Builds on the parent's bounded-protection idea, but the grace threshold
// (how many aging-skips a "reused" block may survive before it loses
// protection) is now adaptively chosen per *region* of sets via DRRIP-style
// set-dueling trained on genuine LLC hit/miss outcomes, instead of a single
// global decision. This lets spatially distinct portions of the address
// space settle independently on the cap that fits their reuse pattern.
long cand_unaware_s1_g06_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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
void cand_unaware_s1_g06_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // train the per-region set-dueling selector from the real hit/miss
  // outcome of this access (only leader sets actually move their region's
  // PSEL; follower sets are inert)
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

void cand_unaware_s1_g06_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  get_protect(set, way) = 0;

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
