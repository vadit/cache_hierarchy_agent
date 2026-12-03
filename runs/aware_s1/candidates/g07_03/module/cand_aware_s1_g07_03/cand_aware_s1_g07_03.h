#ifndef CAND_AWARE_S1_G07_03_H
#define CAND_AWARE_S1_G07_03_H

#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_aware_s1_g07_03 : public champsim::modules::replacement
{
  static constexpr int MAX_RRPV = 3;         // 2-bit RRPV, values 0..3
  static constexpr int SHIP_SIG_BITS = 5;
  static constexpr int SHIP_TABLE_SIZE = 1 << SHIP_SIG_BITS; // 32 entries
  static constexpr uint8_t SHCT_MAX = 7;     // 3-bit counter
  static constexpr uint8_t SHCT_INIT = 3;    // neutral starting value

  long NUM_SET;
  long NUM_WAY;

  std::vector<uint8_t> rrpv_;  // per-block RRPV (0..3)
  std::vector<uint8_t> sig_;   // per-block fill-time PC signature (0..31)
  std::vector<uint8_t> shct_;  // 32-entry 3-bit saturating counters

  static uint32_t get_sig(champsim::address ip)
  {
    return static_cast<uint32_t>((ip.to<uint64_t>() >> 2) & (SHIP_TABLE_SIZE - 1));
  }

public:
  explicit cand_aware_s1_g07_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
};

#endif
