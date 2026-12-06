#include "cand_aware_s1_g01_06.h"

#include <algorithm>

cand_aware_s1_g01_06::cand_aware_s1_g01_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), RRPV_MAX),
      sig(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0),
      shct(static_cast<std::size_t>(SIG_SIZE), 1), // start weak-reuse
      view(cache)
{
}

uint8_t cand_aware_s1_g01_06::hash_pc(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  v ^= v >> 13;
  v ^= v >> 23;
  return static_cast<uint8_t>(v & SIG_MASK);
}

long cand_aware_s1_g01_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto base = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY);
  bool queried = false;

  while (true) {
    long found = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] == RRPV_MAX) {
        found = w;
        break;
      }
    }

    if (found >= 0) {
      if (!queried && current_set[found].valid) {
        queried = true;
        bool resident = view.upper_resident(current_set[found].address);
        if (resident) {
          // Still live in L1/L2 even though the LLC saw no hit: give it one
          // extra round instead of silently back-invalidating a hot line.
          rrpv[base + static_cast<std::size_t>(found)] = RRPV_MAX - 1;
          continue;
        }
      }

      // Train the signature history counter table on the outcome of this
      // block before it is evicted.
      uint8_t s = sig[base + static_cast<std::size_t>(found)];
      if (current_set[found].reused) {
        if (shct[s] < SHCT_MAX)
          shct[s]++;
      } else {
        if (shct[s] > 0)
          shct[s]--;
      }
      return found;
    }

    // Age every line in the set and retry.
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] < RRPV_MAX)
        rrpv[base + static_cast<std::size_t>(w)]++;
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

  if (hit) {
    auto idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);
    rrpv[idx] = 0;
  }
}

void cand_aware_s1_g01_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);

  uint8_t s = (type == access_type::WRITE) ? static_cast<uint8_t>(0) : hash_pc(ip);
  sig[idx] = s;

  uint8_t conf = shct[s];
  uint8_t insert_rrpv;
  if (type == access_type::PREFETCH) {
    insert_rrpv = RRPV_MAX; // conservative without confirmed reuse evidence
  } else if (conf >= 5) {
    insert_rrpv = 0;
  } else if (conf >= 2) {
    insert_rrpv = static_cast<uint8_t>(RRPV_MAX - 1);
  } else {
    insert_rrpv = RRPV_MAX;
  }
  rrpv[idx] = insert_rrpv;
}
