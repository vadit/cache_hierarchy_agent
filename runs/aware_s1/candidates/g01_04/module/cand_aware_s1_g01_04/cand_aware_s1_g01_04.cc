#include "cand_aware_s1_g01_04.h"

#include "access_type.h"

cand_aware_s1_g01_04::cand_aware_s1_g01_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(cache->NUM_SET) * static_cast<std::size_t>(cache->NUM_WAY), RRPV_MAX),
      view(cache)
{
}

long cand_aware_s1_g01_04::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
                                    champsim::address /*ip*/, champsim::address /*full_addr*/, access_type /*type*/)
{
  // Standard SRRIP aging: keep bumping all RRPVs until someone reaches RRPV_MAX
  bool found_max = false;
  while (!found_max) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[idx(set, w)] == RRPV_MAX) {
        found_max = true;
        break;
      }
    }
    if (!found_max) {
      for (long w = 0; w < NUM_WAY; ++w) {
        if (rrpv[idx(set, w)] < RRPV_MAX)
          ++rrpv[idx(set, w)];
      }
    }
  }

  // Among ways with RRPV_MAX, use hierarchy signals to break ties:
  //   rank 2: block no longer resident anywhere upstream  -> truly dead, evict first
  //   rank 1: resident upstream but not re-referenced yet -> likely cold, evict next
  //   rank 0: resident and re-referenced upstream          -> still hot, keep if possible
  long best_way = -1;
  int best_rank = -1;

  for (long w = 0; w < NUM_WAY; ++w) {
    if (rrpv[idx(set, w)] != RRPV_MAX)
      continue;

    int rank = 0;
    bool resident = view.upper_resident(current_set[w].address);
    if (!resident) {
      rank = 2;
    } else if (!view.upper_rereferenced(current_set[w].address)) {
      rank = 1;
    }

    if (rank > best_rank) {
      best_rank = rank;
      best_way = w;
      if (rank == 2)
        break; // can't do better than "truly dead"
    }
  }

  return best_way;
}

void cand_aware_s1_g01_04::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/,
                                                  champsim::address /*ip*/, champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (way >= NUM_WAY)
    return; // training-only miss signal, no state to index

  if (hit) {
    rrpv[idx(set, way)] = 0;
  }
}

void cand_aware_s1_g01_04::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/,
                                               champsim::address /*ip*/, champsim::address /*victim_addr*/, access_type type)
{
  if (type == access_type::PREFETCH) {
    rrpv[idx(set, way)] = RRPV_INSERT_PREFETCH;
  } else {
    rrpv[idx(set, way)] = RRPV_INSERT_DEMAND;
  }
}

void cand_aware_s1_g01_04::replacement_final_stats() {}
