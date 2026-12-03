#include "cand_aware_s1_g02_05.h"

cand_aware_s1_g02_05::cand_aware_s1_g02_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<size_t>(NUM_SET), std::vector<uint8_t>(static_cast<size_t>(NUM_WAY), MAX_RRPV)),
      view(cache)
{
}

long cand_aware_s1_g02_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  while (true) {
    long fallback = -1;

    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[set][w] == MAX_RRPV) {
        if (fallback == -1) {
          fallback = w;
        }
        if (!view.upper_resident(current_set[w].address)) {
          return w;
        }
      }
    }

    if (fallback != -1) {
      return fallback;
    }

    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[set][w] < MAX_RRPV) {
        rrpv[set][w]++;
      }
    }
  }
}

void cand_aware_s1_g02_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit && way >= 0 && way < NUM_WAY) {
    rrpv[set][way] = 0;
  }
}

void cand_aware_s1_g02_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  if (type == access_type::PREFETCH) {
    rrpv[set][way] = MAX_RRPV;
  } else {
    rrpv[set][way] = static_cast<uint8_t>(MAX_RRPV - 1);
  }
}

void cand_aware_s1_g02_05::replacement_final_stats() {}
