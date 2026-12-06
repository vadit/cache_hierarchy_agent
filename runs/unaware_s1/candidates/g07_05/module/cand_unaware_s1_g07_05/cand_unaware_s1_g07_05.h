#ifndef CAND_UNAWARE_S1_G07_05_H
#define CAND_UNAWARE_S1_G07_05_H

#include <cstdint>
#include <vector>
#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g07_05 : public champsim::modules::replacement
{
  const long NUM_SET;
  const long NUM_WAY;

  // per-block state
  std::vector<uint8_t> rrpv;      // 2 bits used, stored as uint8_t
  std::vector<uint8_t> sig;       // 5 bits used, stored as uint8_t

  // SHCT: 32-entry saturating counter table (3 bits each)
  static constexpr int SHCT_SIZE = 32;
  std::vector<uint8_t> shct;

  static constexpr uint8_t RRPV_MAX = 3;
  static constexpr uint8_t SHCT_MAX = 7;
  static constexpr uint8_t SHCT_THRESHOLD = 4;

  inline uint32_t hash_ip(champsim::address ip) const
  {
    uint64_t v = ip.to<uint64_t>();
    v = (v >> 2) ^ (v >> 7) ^ (v >> 13);
    return static_cast<uint32_t>(v & (SHCT_SIZE - 1));
  }

  inline long index(long set, long way) const { return set * NUM_WAY + way; }

public:
  explicit cand_unaware_s1_g07_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                    champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
