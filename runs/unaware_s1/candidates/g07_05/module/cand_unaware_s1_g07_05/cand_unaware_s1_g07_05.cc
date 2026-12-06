#include "cand_unaware_s1_g07_05.h"
#include <algorithm>

cand_unaware_s1_g07_05::cand_unaware_s1_g07_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<size_t>(NUM_SET) * static_cast<size_t>(NUM_WAY), RRPV_MAX),
      sig(static_cast<size_t>(NUM_SET) * static_cast<size_t>(NUM_WAY), 0),
      shct(SHCT_SIZE, SHCT_THRESHOLD)
{
}

long cand_unaware_s1_g07_05::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set,
                                    const champsim::cache_block* current_set, champsim::address /*ip*/,
                                    champsim::address /*full_addr*/, access_type /*type*/)
{
  // standard SRRIP victim search: find a block with RRPV == RRPV_MAX, else age all and retry
  while (true) {
    for (long way = 0; way < NUM_WAY; ++way) {
      long idx = index(set, way);
      if (rrpv[idx] == RRPV_MAX) {
        // train SHCT using the outgoing block's observed reuse before it is overwritten
        uint32_t s = sig[idx];
        if (current_set[way].reused) {
          if (shct[s] < SHCT_MAX)
            shct[s]++;
        } else {
          if (shct[s] > 0)
            shct[s]--;
        }
        return way;
      }
    }
    for (long way = 0; way < NUM_WAY; ++way) {
      long idx = index(set, way);
      if (rrpv[idx] < RRPV_MAX)
        rrpv[idx]++;
    }
  }
}

void cand_unaware_s1_g07_05::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way,
                                                 champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                 champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (hit != 0 && way >= 0 && way < NUM_WAY) {
    long idx = index(set, way);
    rrpv[idx] = 0;
  }
  // misses (way == NUM_WAY) carry no indexable state here; training handled at fill/eviction time.
}

void cand_unaware_s1_g07_05::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/,
                                               champsim::address ip, champsim::address /*victim_addr*/, access_type type)
{
  long idx = index(set, way);

  uint32_t s = hash_ip(ip);
  sig[idx] = static_cast<uint8_t>(s);

  bool predict_reuse = (shct[s] >= SHCT_THRESHOLD);

  if (type == access_type::PREFETCH) {
    // prefetches default to a conservative insertion unless the signature has shown reuse
    rrpv[idx] = predict_reuse ? 1 : RRPV_MAX;
  } else {
    rrpv[idx] = predict_reuse ? 1 : RRPV_MAX;
  }
}

void cand_unaware_s1_g07_05::replacement_final_stats() {}
