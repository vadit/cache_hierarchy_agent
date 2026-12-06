#include "cand_unaware_s1_g05_05.h"

#include <algorithm>
#include <iterator>

#include "champsim.h"

cand_unaware_s1_g05_05::cand_unaware_s1_g05_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      skip_count(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0)
{
}

int& cand_unaware_s1_g05_05::get_rrpv(long set, long way)
{
  return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

int& cand_unaware_s1_g05_05::get_skip(long set, long way)
{
  return skip_count.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

// find replacement victim
long cand_unaware_s1_g05_05::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
                                   champsim::address /*ip*/, champsim::address /*full_addr*/, access_type /*type*/)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  // Determine how much aging would be needed to bring the current maximum
  // RRPV up to maxRRPV (standard RRIP aging amount).
  auto max_it = std::max_element(begin, end);
  int rrpv_update = maxRRPV - *max_it;

  if (rrpv_update != 0) {
    for (long w = 0; w < NUM_WAY; ++w) {
      int& rr = get_rrpv(set, w);
      int& sk = get_skip(set, w);

      // Blocks that have been demand-reused in this cache get a bounded
      // number of "free passes" from aging, so that genuinely hot blocks
      // are not aged away purely because other ways in the set are
      // thrashing. Once the skip budget is exhausted, the block is forced
      // to age like any other, guaranteeing it periodically becomes
      // eligible for eviction again (preventing indefinite camping by a
      // stale-but-once-reused block).
      if (current_set[w].reused && sk < maxSkip) {
        ++sk;
        continue;
      }

      rr += rrpv_update;
      if (current_set[w].reused) {
        // Forced aging consumed the protection; reset the budget so a
        // genuinely still-hot block can earn fresh protection after its
        // next hit, but only after having actually been aged once.
        sk = 0;
      }
    }
  }

  // After aging, at least one way has RRPV == maxRRPV. Break ties among
  // maximal-RRPV candidates by preferring a way that has NOT been
  // demand-hit ("reused") since fill, since destroying a demonstrably
  // useful line also invalidates its still-live copies in the inclusive
  // L2/L1. Fall back to a reused way only if every maximal-RRPV candidate
  // has been reused.
  long best_nonreused = -1;
  long best_any = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (get_rrpv(set, w) == maxRRPV) {
      if (best_any == -1)
        best_any = w;
      if (!current_set[w].reused && best_nonreused == -1)
        best_nonreused = w;
    }
  }

  if (best_nonreused != -1)
    return best_nonreused;

  return best_any;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g05_05::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (hit) {
    get_rrpv(set, way) = 0;
    // A fresh demonstrated hit resets the skip budget, giving the block a
    // full new allotment of aging protection earned by this reuse.
    get_skip(set, way) = 0;
  }
}

void cand_unaware_s1_g05_05::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address /*ip*/,
                                              champsim::address /*victim_addr*/, access_type type)
{
  get_skip(set, way) = 0;

  // writebacks (from L2, no demand signal) are inserted as distant re-reference
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV;
    return;
  }

  // standard SRRIP insertion: moderately distant, giving new lines a chance
  // to be promoted to RRPV=0 on their first hit before being aged out
  get_rrpv(set, way) = maxRRPV - 1;
}
