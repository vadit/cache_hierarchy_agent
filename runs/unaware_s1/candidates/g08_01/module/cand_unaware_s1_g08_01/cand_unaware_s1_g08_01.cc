#include "cand_unaware_s1_g08_01.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g08_01::cand_unaware_s1_g08_01(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      protect_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      last_victim_protect(static_cast<std::size_t>(NUM_SET), uint8_t{0}),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      sampler_rr_ptr(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS, uint8_t{0}),
      sampler_tag_bits(cache->OFFSET_BITS), set_categorizer(champsim::msl::get_sample_rate(NUM_SET))
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g08_01::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g08_01::get_protect(long set, long way) { return protect_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_unaware_s1_g08_01::is_tight_leader(long set) const { return (set % LEADER_SPACING) == 0; }
bool cand_unaware_s1_g08_01::is_loose_leader(long set) const { return (set % LEADER_SPACING) == (LEADER_SPACING / 2); }

uint32_t cand_unaware_s1_g08_01::addr_tag_of(champsim::address a) const
{
  return static_cast<uint32_t>(a.slice_upper(sampler_tag_bits).to<uint64_t>() & 0xFFFFFFu);
}

uint32_t cand_unaware_s1_g08_01::ip_sig_of(champsim::address ip) const
{
  using namespace champsim::data::data_literals;
  return static_cast<uint32_t>(ip.slice_lower<32_b>().to<uint64_t>() % SHCT_PRIME);
}

// Follower sets resolve their grace cap through a hysteretic dead-zone
// (sticky register), just like Parent B, so transient PSEL fluctuations
// near the midpoint do not flip the decision on every access.
uint8_t cand_unaware_s1_g08_01::get_cap(long set)
{
  if (is_tight_leader(set))
    return PROTECT_CAP_TIGHT;
  if (is_loose_leader(set))
    return PROTECT_CAP_LOOSE;

  if (PSEL >= PSEL_HIGH)
    follower_cap = PROTECT_CAP_LOOSE;
  else if (PSEL <= PSEL_LOW)
    follower_cap = PROTECT_CAP_TIGHT;
  // else: keep previous follower_cap (hysteresis dead-zone)

  return follower_cap;
}

// Trains PSEL from real miss outcomes in the leader sets, weighted by how
// costly the just-evicted victim appeared to be: weight 2 if the victim
// had already consumed at least one unit of protect-grace (i.e. it was
// actively protected by the policy because it looked "reused", a much
// stronger signal than a bare reused-bit check), weight 1 otherwise.
void cand_unaware_s1_g08_01::train_psel(long set, uint16_t weight)
{
  if (is_tight_leader(set)) {
    PSEL = static_cast<uint16_t>(std::min<uint32_t>(static_cast<uint32_t>(PSEL) + weight, PSEL_MAX));
  } else if (is_loose_leader(set)) {
    PSEL = static_cast<uint16_t>((PSEL > weight) ? PSEL - weight : 0);
  }
}

// find replacement victim
//
// SRRIP aging with bounded per-block protect-grace for blocks marked
// "reused" (still hot in L2/L1): during an aging sweep, a reused block may
// skip incrementing its RRPV up to `cap` times before it must age like any
// other block. The cap comes from DRRIP-style leader/follower set dueling
// (hysteretic, from Parent B). We also record the chosen victim's grace
// level so update_replacement_state can weight PSEL training by how
// "exhausted" that victim's protection already was.
long cand_unaware_s1_g08_01::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  auto rrpv_begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto protect_begin = std::next(std::begin(protect_cnt), set * NUM_WAY);
  const uint8_t cap = get_cap(set);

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
    if (victim != -1) {
      last_victim_protect[static_cast<std::size_t>(set)] = *std::next(protect_begin, victim);
      return victim;
    }
    if (any_at_max != -1) {
      last_victim_protect[static_cast<std::size_t>(set)] = *std::next(protect_begin, any_at_max);
      return any_at_max; // all maxRRPV candidates currently protected; must still evict one
    }

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(rrpv_begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1;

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
      for (long w = 0; w < NUM_WAY; ++w) {
        *std::next(rrpv_begin, w) += delta;
        *std::next(protect_begin, w) = PROTECT_HARD_MAX;
      }
    }
  }

  last_victim_protect[static_cast<std::size_t>(set)] = *std::next(protect_begin, 0);
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g08_01::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  // Train PSEL from ground-truth LLC miss outcomes in leader sets, weighted
  // by whether the just-evicted victim (chosen in find_victim, which runs
  // before this call on a miss) had already consumed protect-grace --
  // a stronger, lower-noise indicator of a costly eviction than a bare
  // reused-bit check.
  if (!hit) {
    uint16_t weight = (last_victim_protect[static_cast<std::size_t>(set)] > 0) ? 2 : 1;
    train_psel(set, weight);
  }

  // SHiP-lite sampler update (only for sampled sets)
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    uint32_t tag = addr_tag_of(full_addr);
    auto match = std::find_if(s_set_begin, s_set_end, [tag](const auto& x) { return x.valid && x.addr_tag == tag; });

    if (match != s_set_end) {
      SHCT[triggering_cpu][match->ip_sig] -= 1;
      match->used = true;
    } else {
      auto ptr_idx = s_idx + champsim::msl::get_num_samples(NUM_SET) * triggering_cpu;
      auto& ptr = sampler_rr_ptr[static_cast<std::size_t>(ptr_idx)];
      match = std::next(s_set_begin, ptr);
      ptr = static_cast<uint8_t>((ptr + 1) % NUM_WAY);

      if (match->valid && !match->used) {
        SHCT[triggering_cpu][match->ip_sig] += 1;
      }

      match->valid = true;
      match->used = false;
      match->addr_tag = tag;
      match->ip_sig = ip_sig_of(ip);
    }
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    get_protect(set, way) = 0; // real hit refreshes full protection grace
  }
}

void cand_unaware_s1_g08_01::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  get_protect(set, way) = 0;

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  // SHIP prediction
  uint32_t sig = ip_sig_of(ip);
  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][sig].is_max())
    get_rrpv(set, way) = maxRRPV;
}
