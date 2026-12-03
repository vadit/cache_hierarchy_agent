#include "cand_aware_s1_g07_04.h"

#include <algorithm>

cand_aware_s1_g07_04::cand_aware_s1_g07_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache)
{
  rrpv.assign(static_cast<size_t>(NUM_SET), std::vector<uint8_t>(static_cast<size_t>(NUM_WAY), MAX_RRPV));
}

long cand_aware_s1_g07_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto& set_rrpv = rrpv[static_cast<size_t>(set)];

  // Age the whole set until at least one way reaches MAX_RRPV.
  while (true) {
    bool found = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (set_rrpv[static_cast<size_t>(w)] == MAX_RRPV) {
        found = true;
        break;
      }
    }
    if (found)
      break;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (set_rrpv[static_cast<size_t>(w)] < MAX_RRPV)
        ++set_rrpv[static_cast<size_t>(w)];
    }
  }

  // Collect candidates at MAX_RRPV.
  std::vector<long> candidates;
  candidates.reserve(static_cast<size_t>(NUM_WAY));
  for (long w = 0; w < NUM_WAY; ++w) {
    if (set_rrpv[static_cast<size_t>(w)] == MAX_RRPV)
      candidates.push_back(w);
  }

  // Among candidates, prefer one that is no longer resident in the upper
  // levels (truly dead), limiting cross-level queries to the first two
  // candidates.
  size_t query_limit = std::min<size_t>(candidates.size(), 2);
  for (size_t i = 0; i < query_limit; ++i) {
    long w = candidates[i];
    if (!current_set[w].valid)
      continue;
    if (!view.upper_resident(current_set[w].address))
      return w;
  }

  return candidates.front();
}

void cand_aware_s1_g07_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (way == NUM_WAY) {
    // Miss path used only for training signals; block is not yet resident.
    return;
  }

  if (hit) {
    rrpv[static_cast<size_t>(set)][static_cast<size_t>(way)] = 0;
  }
}

void cand_aware_s1_g07_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  uint8_t ins_rrpv = SRRIP_INSERT;
  if (type == access_type::PREFETCH) {
    ins_rrpv = MAX_RRPV;
  }

  rrpv[static_cast<size_t>(set)][static_cast<size_t>(way)] = ins_rrpv;
}

void cand_aware_s1_g07_04::replacement_final_stats() {}
