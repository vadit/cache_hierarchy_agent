#include "cand_unaware_s1_g08_06.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g08_06::cand_unaware_s1_g08_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      hit_streak(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      stall_counter(static_cast<std::size_t>(NUM_SET), 0),
      last_victim_streak(static_cast<std::size_t>(NUM_SET), 0)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g08_06::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g08_06::get_streak(long set, long way) { return hit_streak.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// Classify a set as one of two small dueling leader groups (1/64 of sets
// each, non-overlapping) or as a follower that adopts whichever threshold
// is currently winning according to PSEL.
cand_unaware_s1_g08_06::leader_kind_t cand_unaware_s1_g08_06::leader_kind(long set) const
{
  long m = set & 63;
  if (m == 0)
    return leader_kind_t::AGGRESSIVE;
  if (m == 32)
    return leader_kind_t::PATIENT;
  return leader_kind_t::FOLLOWER;
}

uint8_t cand_unaware_s1_g08_06::get_stall_max(long set) const
{
  switch (leader_kind(set)) {
  case leader_kind_t::AGGRESSIVE:
    return STALL_AGGR;
  case leader_kind_t::PATIENT:
    return STALL_PATIENT;
  default:
    // Follower sets: pick whichever threshold has produced fewer
    // (weighted) misses recently across the leader sets. PSEL rises
    // toward PSEL_MAX when the AGGRESSIVE leaders are outperforming
    // (fewer/cheaper misses than PATIENT leaders), and falls toward 0
    // otherwise.
    return (PSEL >= PSEL_MID) ? STALL_AGGR : STALL_PATIENT;
  }
}

// find replacement victim
//
// Same SRRIP/SHiP-lite base as the parent: among RRPV==maxRRPV candidates,
// prefer evicting a block with the lowest hit-streak value (least
// recently/often re-hit) over one with a higher streak (more likely still
// hot in L2/L1, so evicting it triggers a costly inclusion
// back-invalidation). When no block is yet at maxRRPV, the aging sweep
// skips incrementing RRPV for blocks with streak>0 so they age more
// slowly than never-hit SHiP-inserted blocks.
//
// A small per-set stall counter bounds how many consecutive times this
// protection may be applied before we force a full aging sweep that also
// ages streaked blocks, so stale-but-once-hot blocks cannot camp forever.
// The saturation point of that counter is chosen per-set by a PSEL
// set-dueling mechanism. We also record the streak value of the victim we
// are about to return, so update_replacement_state can weight the PSEL
// training signal by a graded measure of how costly this particular miss
// was.
long cand_unaware_s1_g08_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  const uint8_t stall_max = get_stall_max(set);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    int best_streak = 256;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(begin, w);
      if (rrpv == maxRRPV) {
        int s = get_streak(set, w);
        if (s < best_streak) {
          best_streak = s;
          victim = w;
        }
      }
    }
    if (victim != -1) {
      last_victim_streak[static_cast<std::size_t>(set)] = static_cast<uint8_t>(best_streak);
      return victim;
    }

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
        if (get_streak(set, w) == 0) {
          *std::next(begin, w) += delta;
          progressed = true;
        }
      }
    }

    if (force_full_age || !progressed) {
      // Either the stall budget for this set is exhausted, or every block
      // in the set has been hit at least once: in both cases age everyone
      // so progress is guaranteed and streaked blocks eventually become
      // evictable.
      for (long w = 0; w < NUM_WAY; ++w)
        *std::next(begin, w) += delta;
      stall_counter[static_cast<std::size_t>(set)] = 0;
    } else {
      if (stall_counter[static_cast<std::size_t>(set)] < stall_max)
        ++stall_counter[static_cast<std::size_t>(set)];
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  last_victim_streak[static_cast<std::size_t>(set)] = get_streak(set, 0);
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g08_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  // Train PSEL from ground-truth LLC hit/miss outcomes observed in the
  // leader sets, weighted by how costly the miss appears to have been: a
  // miss that evicted a block with a high hit-streak (repeatedly hit,
  // likely still hot in L1/L2 and now forcibly back-invalidated by
  // inclusion) is a much stronger signal that the active threshold is too
  // aggressive than a miss that evicted a block hit only once or never. By
  // the time this function is called for a miss, find_victim has already
  // run for this access and recorded that streak in
  // last_victim_streak[set].
  if (!hit) {
    auto lk = leader_kind(set);
    if (lk != leader_kind_t::FOLLOWER) {
      uint16_t weight = static_cast<uint16_t>(1 + last_victim_streak[static_cast<std::size_t>(set)]);
      if (lk == leader_kind_t::AGGRESSIVE) {
        PSEL = (PSEL > weight) ? static_cast<uint16_t>(PSEL - weight) : 0;
      } else { // PATIENT
        PSEL = (static_cast<uint32_t>(PSEL) + weight <= PSEL_MAX) ? static_cast<uint16_t>(PSEL + weight) : PSEL_MAX;
      }
    }
  }

  // update sampler (compact: only truncated tag/ip hashes are stored)
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    const auto addr_tag = static_cast<uint16_t>(full_addr.to<uint64_t>() >> champsim::to_underlying(intern_->OFFSET_BITS));
    const auto ip_tag = static_cast<uint16_t>(ip.to<uint64_t>());

    // check hit
    auto match = std::find_if(s_set_begin, s_set_end, [addr_tag](const SAMPLER_class& x) { return x.valid && x.addr_tag == addr_tag; });
    if (match != s_set_end) {
      auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](const SAMPLER_class& x, const SAMPLER_class& y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->addr_tag = addr_tag;
      match->ip_tag = ip_tag;
      match->used = false;
    }

    // update LRU state (truncated timestamp, monotonic modulo wraparound is
    // an acceptable approximation for this small sampler)
    match->last_used = static_cast<uint16_t>(access_count++);
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    uint8_t& s = get_streak(set, way);
    if (s < STREAK_MAX)
      ++s;
  }
}

void cand_unaware_s1_g08_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  get_streak(set, way) = 0;

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  // SHIP prediction
  const auto ip_tag = static_cast<uint16_t>(ip.to<uint64_t>());
  auto SHCT_idx = static_cast<std::size_t>(ip_tag) % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
