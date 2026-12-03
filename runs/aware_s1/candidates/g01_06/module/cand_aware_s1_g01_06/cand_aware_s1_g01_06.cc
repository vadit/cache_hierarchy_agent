#include "cand_aware_s1_g01_06.h"

cand_aware_s1_g01_06::cand_aware_s1_g01_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache)
{
  rrpv.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), RRPV_MAX);
  sig.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0);
  shct.fill(SHCT_LIVE_THRESHOLD); // neutral-ish starting point, slightly biased live
}

uint8_t cand_aware_s1_g01_06::make_signature(champsim::address ip)
{
  uint64_t raw = ip.to<uint64_t>();
  return static_cast<uint8_t>((raw >> 2) & 0x1Full);
}

long cand_aware_s1_g01_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  // Standard SRRIP aging: keep incrementing all RRPVs in the set until
  // at least one block reaches RRPV_MAX, then collect those candidates.
  for (;;) {
    std::vector<long> candidates;
    candidates.reserve(static_cast<std::size_t>(NUM_WAY));
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[idx(set, w)] == RRPV_MAX) {
        candidates.push_back(w);
      }
    }

    if (!candidates.empty()) {
      long victim_way = candidates.front();

      if (candidates.size() > 1) {
        int queries = 0;
        for (long w : candidates) {
          if (queries >= MAX_UPPER_QUERIES) {
            break;
          }
          ++queries;
          if (!view.upper_resident(current_set[w].address)) {
            victim_way = w;
            break;
          }
        }
      }

      // Train SHCT based on whether the chosen victim was reused while resident.
      uint8_t victim_sig = sig[idx(set, victim_way)];
      if (current_set[victim_way].reused) {
        if (shct[victim_sig] < SHCT_MAX) {
          ++shct[victim_sig];
        }
      } else {
        if (shct[victim_sig] > 0) {
          --shct[victim_sig];
        }
      }

      return victim_way;
    }

    // No block at RRPV_MAX yet: age the whole set.
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[idx(set, w)] < RRPV_MAX) {
        ++rrpv[idx(set, w)];
      }
    }
  }
}

void cand_aware_s1_g01_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit == 0) {
    // Miss lookup before fill: nothing to update here, fills are handled in
    // replacement_cache_fill.
    return;
  }

  if (way >= NUM_WAY) {
    return;
  }

  // Demand hit: promote to MRU-equivalent and reinforce the signature's live prediction.
  rrpv[idx(set, way)] = 0;
  uint8_t s = sig[idx(set, way)];
  if (shct[s] < SHCT_MAX) {
    ++shct[s];
  }
}

void cand_aware_s1_g01_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  uint8_t new_sig = (type == access_type::WRITE) ? 0 : make_signature(ip);
  sig[idx(set, way)] = new_sig;

  if (shct[new_sig] >= SHCT_LIVE_THRESHOLD) {
    rrpv[idx(set, way)] = 0;
  } else {
    rrpv[idx(set, way)] = RRPV_MAX;
  }
}

void cand_aware_s1_g01_06::replacement_final_stats() {}
