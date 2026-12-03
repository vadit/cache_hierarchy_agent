#include "cand_aware_s1_g05_02.h"

#include <algorithm>

cand_aware_s1_g05_02::cand_aware_s1_g05_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache)
{
  rrpv.assign(static_cast<std::size_t>(NUM_SET) * static_cast<std::size_t>(NUM_WAY), MAX_RRPV);
  signature.assign(static_cast<std::size_t>(NUM_SET) * static_cast<std::size_t>(NUM_WAY), 0);
  shct.assign(SIG_TABLE_SIZE, SHCT_THRESHOLD); // start at mid-point (weak reuse)
}

uint8_t cand_aware_s1_g05_02::get_signature(champsim::address ip) const
{
  uint64_t raw = ip.to<uint64_t>();
  uint64_t h = (raw >> 2) ^ (raw >> 7) ^ (raw >> 13);
  return static_cast<uint8_t>(h & (SIG_TABLE_SIZE - 1));
}

long cand_aware_s1_g05_02::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set,
                                    const champsim::cache_block* current_set, champsim::address /*ip*/,
                                    champsim::address /*full_addr*/, access_type /*type*/)
{
  const long base = set * NUM_WAY;

  long victim = -1;
  while (victim == -1) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + w] == MAX_RRPV) {
        victim = w;
        break;
      }
    }
    if (victim == -1) {
      for (long w = 0; w < NUM_WAY; ++w) {
        if (rrpv[base + w] < MAX_RRPV) {
          rrpv[base + w]++;
        }
      }
    }
  }

  // Cross-level protection check (bounded to at most 4 upper-level queries)
  champsim::address victim_addr = current_set[victim].address;
  if (view.upper_resident(victim_addr) && view.upper_rereferenced(victim_addr)) {
    // Find alternative candidate: way with highest RRPV among the remaining ways.
    long alt = -1;
    uint8_t best_rrpv = 0;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (w == victim) {
        continue;
      }
      if (rrpv[base + w] >= best_rrpv) {
        best_rrpv = rrpv[base + w];
        alt = w;
      }
    }

    if (alt != -1) {
      champsim::address alt_addr = current_set[alt].address;
      if (!(view.upper_resident(alt_addr) && view.upper_rereferenced(alt_addr))) {
        // Evict the alternative instead; give the original victim a reprieve.
        rrpv[base + victim] = (MAX_RRPV > 0) ? static_cast<uint8_t>(MAX_RRPV - 1) : 0;
        victim = alt;
      }
    }
  }

  // Train SHCT based on the outcome of the block we are about to evict.
  uint8_t evicted_sig = signature[base + victim];
  if (!current_set[victim].reused) {
    if (shct[evicted_sig] > 0) {
      shct[evicted_sig]--;
    }
  } else {
    if (shct[evicted_sig] < SHCT_MAX) {
      shct[evicted_sig]++;
    }
  }

  return victim;
}

void cand_aware_s1_g05_02::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way,
                                                 champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                 champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (hit != 0 && way < NUM_WAY) {
    const long idx = set * NUM_WAY + way;
    rrpv[idx] = 0;
    uint8_t sig = signature[idx];
    if (shct[sig] < SHCT_MAX) {
      shct[sig]++;
    }
  }
  // Misses (way == NUM_WAY) are not used to index state here.
}

void cand_aware_s1_g05_02::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way,
                                               champsim::address /*full_addr*/, champsim::address ip,
                                               champsim::address /*victim_addr*/, access_type type)
{
  const long idx = set * NUM_WAY + way;
  uint8_t sig = get_signature(ip);
  signature[idx] = sig;

  bool predicted_reused = shct[sig] >= SHCT_THRESHOLD;

  if (type == access_type::PREFETCH) {
    // Unconfirmed prefetch benefit: insert distant regardless of prediction.
    rrpv[idx] = MAX_RRPV;
  } else if (predicted_reused) {
    rrpv[idx] = (MAX_RRPV >= 2) ? static_cast<uint8_t>(MAX_RRPV - 2) : 0;
  } else {
    rrpv[idx] = MAX_RRPV;
  }
}

void cand_aware_s1_g05_02::replacement_final_stats() {}
