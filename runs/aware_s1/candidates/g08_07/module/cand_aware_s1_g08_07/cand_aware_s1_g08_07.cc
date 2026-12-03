#include "cand_aware_s1_g08_07.h"

#include <cstdint>

cand_aware_s1_g08_07::cand_aware_s1_g08_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0), sig(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0)
{
  shct.fill(1); // weakly "not reused" initial bias, as in SHiP-lite
}

uint8_t cand_aware_s1_g08_07::get_signature(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13);
  return static_cast<uint8_t>(h & 0x1Full);
}

long cand_aware_s1_g08_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  const long base = set * NUM_WAY;

  while (true) {
    for (long w = 0; w < NUM_WAY; ++w) {
      std::size_t idx = static_cast<std::size_t>(base + w);
      if (rrpv[idx] == RRPV_MAX) {
        // Train SHCT using the outgoing block's observed reuse before we overwrite its signature.
        uint8_t vsig = sig[idx];
        if (!current_set[w].reused) {
          if (shct[vsig] > 0) {
            shct[vsig]--;
          }
        } else {
          if (shct[vsig] < SHCT_MAX) {
            shct[vsig]++;
          }
        }
        return w;
      }
    }
    for (long w = 0; w < NUM_WAY; ++w) {
      std::size_t idx = static_cast<std::size_t>(base + w);
      if (rrpv[idx] < RRPV_MAX) {
        rrpv[idx]++;
      }
    }
  }
}

void cand_aware_s1_g08_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (way >= NUM_WAY) {
    return; // miss indication, nothing to update (handled on fill)
  }

  if (hit) {
    std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);
    rrpv[idx] = 0; // promote on hit

    // Reward the PC signature that produced this reused block.
    uint8_t s = sig[idx];
    if (shct[s] < SHCT_MAX) {
      shct[s]++;
    }
  }
}

void cand_aware_s1_g08_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  uint8_t s = (type == access_type::WRITE) ? 0 : get_signature(ip);
  sig[idx] = s;

  // Insert near (RRPV=0) if this PC signature is historically reused, otherwise insert distant.
  if (shct[s] >= SHCT_THRESHOLD) {
    rrpv[idx] = 0;
  } else {
    rrpv[idx] = RRPV_MAX - 1;
  }
}
