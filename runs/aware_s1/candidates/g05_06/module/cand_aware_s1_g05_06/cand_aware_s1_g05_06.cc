#include "cand_aware_s1_g05_06.h"

#include <algorithm>

cand_aware_s1_g05_06::cand_aware_s1_g05_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache)
{
  rrpv_.assign(static_cast<size_t>(NUM_SET) * static_cast<size_t>(NUM_WAY), 3);
  sig_.assign(static_cast<size_t>(NUM_SET) * static_cast<size_t>(NUM_WAY), 0);
  ship_table_.fill(1); // neutral starting confidence
}

uint8_t cand_aware_s1_g05_06::hash_ip(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  // simple xor-fold hash into 5 bits
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13);
  return static_cast<uint8_t>(h & (SHIP_TABLE_SIZE - 1));
}

long cand_aware_s1_g05_06::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set,
                                    const champsim::cache_block* current_set, champsim::address /*ip*/,
                                    champsim::address /*full_addr*/, access_type /*type*/)
{
  const long base = set * NUM_WAY;

  while (true) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv_[base + w] == 3) {
        long best = w;
        int checks = 0;
        for (long w2 = w; w2 < NUM_WAY && checks < 2; ++w2) {
          if (rrpv_[base + w2] == 3) {
            ++checks;
            if (!view.upper_resident(current_set[w2].address)) {
              best = w2;
              break;
            }
          }
        }

        // Train SHiP table on the true outcome of the evicted block before
        // the slot is overwritten.
        uint8_t old_sig = sig_[base + best];
        if (current_set[best].reused) {
          if (ship_table_[old_sig] < 3)
            ship_table_[old_sig]++;
        } else {
          if (ship_table_[old_sig] > 0)
            ship_table_[old_sig]--;
        }

        return best;
      }
    }

    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv_[base + w] < 3)
        rrpv_[base + w]++;
    }
  }
}

void cand_aware_s1_g05_06::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way,
                                                 champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                 champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (way >= NUM_WAY)
    return; // miss signal only, no state to index

  const long idx = set * NUM_WAY + way;

  if (hit) {
    rrpv_[idx] = 0;
  }
}

void cand_aware_s1_g05_06::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way,
                                               champsim::address /*full_addr*/, champsim::address ip,
                                               champsim::address /*victim_addr*/, access_type type)
{
  const long idx = set * NUM_WAY + way;

  uint8_t sig = (type == access_type::WRITE) ? static_cast<uint8_t>(0) : hash_ip(ip);
  sig_[idx] = sig;

  uint8_t confidence = ship_table_[sig];
  if (confidence >= 2) {
    rrpv_[idx] = 0; // predicted reused -> keep it longer
  } else {
    rrpv_[idx] = 2; // default SRRIP long-reuse-distance insertion
  }
}

void cand_aware_s1_g05_06::replacement_final_stats() {}
