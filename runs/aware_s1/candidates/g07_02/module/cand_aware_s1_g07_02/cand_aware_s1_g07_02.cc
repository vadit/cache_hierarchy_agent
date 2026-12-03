#include "cand_aware_s1_g07_02.h"

#include <algorithm>
#include <cassert>
#include <vector>

cand_aware_s1_g07_02::cand_aware_s1_g07_02(CACHE* cache)
    : replacement(cache),
      NUM_SET(cache->NUM_SET),
      NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV)),
      sig(static_cast<size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(0)),
      view(cache)
{
  shct.fill(static_cast<uint8_t>(SHCT_MAX / 2));
}

uint8_t cand_aware_s1_g07_02::compute_sig(champsim::address ip)
{
  uint64_t raw = ip.to<uint64_t>();
  uint64_t folded = (raw >> 2) ^ (raw >> 7) ^ (raw >> 13);
  return static_cast<uint8_t>(folded & (SIG_TABLE_SIZE - 1));
}

long cand_aware_s1_g07_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  while (true) {
    std::vector<long> candidates;
    candidates.reserve(static_cast<size_t>(NUM_WAY));
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[static_cast<size_t>(idx(set, w))] == MAX_RRPV) {
        candidates.push_back(w);
      }
    }

    if (!candidates.empty()) {
      long victim_way = candidates.front();

      if (candidates.size() > 1) {
        int queries = 0;
        for (long w : candidates) {
          if (queries >= MAX_TIE_QUERIES) {
            break;
          }
          if (!view.upper_resident(current_set[w].address)) {
            victim_way = w;
            break;
          }
          ++queries;
        }
      }

      uint8_t s = sig[static_cast<size_t>(idx(set, victim_way))];
      if (current_set[victim_way].reused) {
        if (shct[s] < SHCT_MAX) {
          ++shct[s];
        }
      } else {
        if (shct[s] > 0) {
          --shct[s];
        }
      }

      return victim_way;
    }

    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[static_cast<size_t>(idx(set, w))] < MAX_RRPV) {
        ++rrpv[static_cast<size_t>(idx(set, w))];
      }
    }
  }
}

void cand_aware_s1_g07_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit != 0 && way < NUM_WAY) {
    rrpv[static_cast<size_t>(idx(set, way))] = 0;
  }
}

void cand_aware_s1_g07_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  uint8_t s = compute_sig(ip);
  sig[static_cast<size_t>(idx(set, way))] = s;

  uint8_t insertion_rrpv;
  if (type == access_type::PREFETCH) {
    insertion_rrpv = static_cast<uint8_t>(MAX_RRPV);
  } else if (shct[s] >= 5) {
    insertion_rrpv = 0;
  } else if (shct[s] >= 2) {
    insertion_rrpv = 2;
  } else {
    insertion_rrpv = static_cast<uint8_t>(MAX_RRPV);
  }

  rrpv[static_cast<size_t>(idx(set, way))] = insertion_rrpv;
}

void cand_aware_s1_g07_02::replacement_final_stats() {}
