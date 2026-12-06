#include "cand_unaware_s1_g08_04.h"

#include <algorithm>
#include <cassert>
#include <iterator>

#include "champsim.h"

cand_unaware_s1_g08_04::cand_unaware_s1_g08_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), offset_bits(static_cast<uint32_t>(cache->OFFSET_BITS)),
      num_sample_groups(std::max<long>(1, NUM_SET / SAMPLE_RATE)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      hot_bit(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      grace_counter(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      stall_counter(static_cast<std::size_t>(NUM_SET), 0),
      sampler(static_cast<std::size_t>(num_sample_groups * NUM_WAY * NUM_CPUS)),
      rr_ptr(static_cast<std::size_t>(num_sample_groups * NUM_CPUS), 0)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

// find replacement victim
//
// Three protection tiers based on the agreement between dynamic LLC reuse
// (`reused`) and the SHiP prediction made at fill time (`hot_bit`):
//   tier 2 (strong, indefinite): both signals agree the block is live.
//   tier 1 (bounded): only one signal is true; protection is allowed but
//            consumes a small per-block grace budget each time it is used
//            to skip aging. Once exhausted, the block becomes evictable
//            like any unprotected block until it is refilled or hit again
//            (a hit renews the grace budget).
//   tier 0 (none): neither signal indicates liveness.
//
// Eviction prefers tier-0 candidates at RRPV==maxRRPV; if none exist we
// must still return a way (no bypass allowed), so we fall back to the
// first candidate at maxRRPV regardless of tier. Aging skips tier>=1 ways
// (consuming grace for tier 1), bounded by a per-set stall counter that
// forces a full age (including protected ways) periodically to guarantee
// progress.
long cand_unaware_s1_g08_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                   champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;

    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv_at(set, w) == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        int tier = tier_of(set, w, current_set[w].reused);
        if (tier == 0) {
          victim = w;
          break;
        }
      }
    }

    if (victim != -1)
      return victim;
    if (any_at_max != -1)
      return any_at_max;

    // No way has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max<int>(cur_max, rrpv_at(set, w));
    int delta = maxRRPV - cur_max;
    if (delta <= 0)
      delta = 1;

    bool force_full_age = (stall_counter[static_cast<std::size_t>(set)] >= STALL_MAX);
    bool progressed = false;

    if (!force_full_age) {
      for (long w = 0; w < NUM_WAY; ++w) {
        int tier = tier_of(set, w, current_set[w].reused);
        if (tier == 0) {
          rrpv_at(set, w) = static_cast<uint8_t>(rrpv_at(set, w) + delta);
          progressed = true;
        } else if (tier == 1) {
          if (grace_at(set, w) > 0)
            --grace_at(set, w);
        }
        // tier == 2: untouched, no decrement.
      }
    }

    if (force_full_age || !progressed) {
      for (long w = 0; w < NUM_WAY; ++w)
        rrpv_at(set, w) = static_cast<uint8_t>(rrpv_at(set, w) + delta);
      stall_counter[static_cast<std::size_t>(set)] = 0;
    } else {
      if (stall_counter[static_cast<std::size_t>(set)] < STALL_MAX)
        ++stall_counter[static_cast<std::size_t>(set)];
    }
  }

  // Safety net: should not be reached given the logic above.
  return 0;
}

// called on every LLC lookup (hit or miss)
void cand_unaware_s1_g08_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;

  // SHIP-lite sampler training on a subset of sets, using compact tags and
  // a round-robin replacement policy for sampler entries (no timestamps
  // needed).
  if (set % SAMPLE_RATE == 0) {
    long sample_idx = (set / SAMPLE_RATE) + num_sample_groups * static_cast<long>(triggering_cpu);
    auto base = static_cast<std::size_t>(sample_idx * NUM_WAY);

    uint16_t cur_tag = static_cast<uint16_t>((full_addr.to<uint64_t>() >> offset_bits) & 0xFFFFu);

    long match_way = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      const auto& e = sampler[base + static_cast<std::size_t>(w)];
      if (e.valid && e.tag == cur_tag) {
        match_way = w;
        break;
      }
    }

    if (match_way != -1) {
      auto& e = sampler[base + static_cast<std::size_t>(match_way)];
      SHCT[triggering_cpu][e.shct_idx] -= 1;
      e.used = true;
    } else {
      auto& rr = rr_ptr[static_cast<std::size_t>(sample_idx)];
      auto& e = sampler[base + static_cast<std::size_t>(rr)];

      if (e.valid && !e.used)
        SHCT[triggering_cpu][e.shct_idx] += 1;

      e.valid = true;
      e.used = false;
      e.tag = cur_tag;
      e.shct_idx = static_cast<uint16_t>(shct_index(ip));

      rr = static_cast<uint8_t>((rr + 1) % NUM_WAY);
    }
  }

  if (hit) {
    rrpv_at(set, way) = 0;
    // A demonstrated demand hit renews the block's grace budget, letting
    // blocks with ongoing reuse keep earning bounded protection even if
    // their SHiP prediction disagrees with observed reuse.
    grace_at(set, way) = GRACE_MAX;
  }
}

void cand_unaware_s1_g08_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  if (access_type{type} == access_type::WRITE) {
    // Writebacks get default near insertion, no extended protection.
    rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV - 1);
    hot_at(set, way) = 0;
    grace_at(set, way) = 0;
    return;
  }

  uint32_t idx = shct_index(ip);
  bool predicted_live = !SHCT[triggering_cpu][idx].is_max();

  rrpv_at(set, way) = predicted_live ? static_cast<uint8_t>(maxRRPV - 1) : static_cast<uint8_t>(maxRRPV);
  hot_at(set, way) = predicted_live ? 1 : 0;
  grace_at(set, way) = GRACE_MAX;
}
