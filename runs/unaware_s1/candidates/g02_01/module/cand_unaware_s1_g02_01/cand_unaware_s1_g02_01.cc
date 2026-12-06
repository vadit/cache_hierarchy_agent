#include "cand_unaware_s1_g02_01.h"

#include <algorithm>
#include <iterator>

#include "champsim.h"

cand_unaware_s1_g02_01::cand_unaware_s1_g02_01(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV)
{
}

int& cand_unaware_s1_g02_01::get_rrpv(long set, long way)
{
  return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

// find replacement victim
long cand_unaware_s1_g02_01::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
                                   champsim::address /*ip*/, champsim::address /*full_addr*/, access_type /*type*/)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  // age all RRPVs so that at least one way reaches maxRRPV (standard RRIP aging)
  auto max_it = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *max_it; rrpv_update != 0) {
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;
  }

  // After aging, at least one way has RRPV == maxRRPV. Standard RRIP picks
  // among those (there may be several ties). We keep that primary ordering
  // (RRPV dominates the choice), but break ties among the maximal-RRPV
  // candidates by preferring a way that has NOT been demand-hit ("reused")
  // in the LLC since fill, since destroying a demonstrably useful line also
  // invalidates its still-live copies in the inclusive L2/L1. We only fall
  // back to evicting a reused way if every maximal-RRPV candidate has been
  // reused, so we never override the RRPV-based victim search itself.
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
void cand_unaware_s1_g02_01::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g02_01::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address /*ip*/,
                                              champsim::address /*victim_addr*/, access_type type)
{
  // writebacks (from L2, no demand signal) are inserted as distant re-reference
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV;
    return;
  }

  // standard SRRIP insertion: moderately distant, giving new lines a chance
  // to be promoted to RRPV=0 on their first hit before being aged out
  get_rrpv(set, way) = maxRRPV - 1;
}
