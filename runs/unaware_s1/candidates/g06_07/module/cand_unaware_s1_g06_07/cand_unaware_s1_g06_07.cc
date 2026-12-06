#include "cand_unaware_s1_g06_07.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g06_07::cand_unaware_s1_g06_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS), stall_counter(static_cast<std::size_t>(NUM_SET), 0)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g06_07::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// Classify a set as one of three small dueling leader groups (1/64 of sets
// each, non-overlapping) or as a follower that adopts whichever threshold
// is currently winning the two-stage tournament described by PSEL_AB and
// PSEL_BC.
cand_unaware_s1_g06_07::leader_kind_t cand_unaware_s1_g06_07::leader_kind(long set) const
{
  long m = set & 63;
  if (m == 0)
    return leader_kind_t::GROUP_A;
  if (m == 21)
    return leader_kind_t::GROUP_B;
  if (m == 42)
    return leader_kind_t::GROUP_C;
  return leader_kind_t::FOLLOWER;
}

uint8_t cand_unaware_s1_g06_07::get_stall_max(long set) const
{
  switch (leader_kind(set)) {
  case leader_kind_t::GROUP_A:
    return STALL_A;
  case leader_kind_t::GROUP_B:
    return STALL_B;
  case leader_kind_t::GROUP_C:
    return STALL_C;
  default: {
    // Follower sets: resolve a two-stage tournament.
    // PSEL_AB > MID means GROUP_A has accumulated more misses than
    // GROUP_B, i.e. B is (at least) as good as A.
    bool B_beats_A = PSEL_AB > PSEL_MID;
    // PSEL_BC > MID means GROUP_B has accumulated more misses than
    // GROUP_C, i.e. C is (at least) as good as B.
    bool C_beats_B = PSEL_BC > PSEL_MID;

    if (!B_beats_A)
      return STALL_A; // A at least as good as B
    if (C_beats_B)
      return STALL_C; // B beaten by A and by C -> C overall best
    return STALL_B;    // B beats A, and ties/beats C -> B is best
  }
  }
}

// find replacement victim
//
// Same SRRIP/SHiP-lite base as the parent: among RRPV==maxRRPV candidates,
// prefer evicting a block that was never reused in the LLC over one that
// was (reused blocks are likely still hot in L2/L1, so evicting them
// triggers a costly inclusion back-invalidation). When no block is yet at
// maxRRPV, the aging sweep skips incrementing RRPV for reused blocks so
// they age more slowly than never-reused SHiP-inserted blocks.
//
// A small per-set stall counter bounds how many consecutive times this
// protection may be applied before we force a full aging sweep that also
// ages reused blocks, so stale-but-reused blocks cannot camp forever. The
// saturation point of that counter is chosen per-set by a two-stage
// set-dueling tournament (3 vs 5 vs 7) trained on real LLC hit/miss
// outcomes, giving thrash-heavy sets (omnetpp) a fast-forcing option,
// long-reuse sets (mcf, cactusADM) a slow-forcing option, and moderate
// sets (wrf, lbm, gromacs) an intermediate option instead of being forced
// into one of the two extremes.
long cand_unaware_s1_g06_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  const uint8_t stall_max = get_stall_max(set);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        if (!current_set[w].reused) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1)
      return victim;
    if (any_at_max != -1)
      return any_at_max; // all maxRRPV candidates have been reused; must still evict one

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1; // safety: force progress if something unexpected happened

    bool force_full_age = (stall_counter[static_cast<std::size_t>(set)] >= stall_max);

    bool progressed = false;
    if (!force_full_age) {
      for (long w = 0; w < NUM_WAY; ++w) {
        if (!current_set[w].reused) {
          *std::next(begin, w) += delta;
          progressed = true;
        }
      }
    }

    if (force_full_age || !progressed) {
      // Either the stall budget for this set is exhausted, or every block
      // in the set is reused: in both cases age everyone so progress is
      // guaranteed and reused blocks eventually become evictable.
      for (long w = 0; w < NUM_WAY; ++w)
        *std::next(begin, w) += delta;
      stall_counter[static_cast<std::size_t>(set)] = 0;
    } else {
      if (stall_counter[static_cast<std::size_t>(set)] < stall_max)
        ++stall_counter[static_cast<std::size_t>(set)];
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g06_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // Train the two-stage tournament from ground-truth LLC hit/miss outcomes
  // observed in the leader sets.
  //   PSEL_AB rises toward A-worse (prefer B) when GROUP_A misses more,
  //   and falls toward A-better (prefer A) when GROUP_B misses more.
  //   PSEL_BC rises toward B-worse (prefer C) when GROUP_B misses more,
  //   and falls toward B-better (prefer B) when GROUP_C misses more.
  if (!hit) {
    auto lk = leader_kind(set);
    if (lk == leader_kind_t::GROUP_A) {
      if (PSEL_AB < PSEL_MAX)
        ++PSEL_AB;
    } else if (lk == leader_kind_t::GROUP_B) {
      if (PSEL_AB > 0)
        --PSEL_AB;
      if (PSEL_BC < PSEL_MAX)
        ++PSEL_BC;
    } else if (lk == leader_kind_t::GROUP_C) {
      if (PSEL_BC > 0)
        --PSEL_BC;
    }
  }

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

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g06_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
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
