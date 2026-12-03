#ifndef CAND_AWARE_S1_G08_02_H
#define CAND_AWARE_S1_G08_02_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "cache.h"
#include "modules.h"

class cand_aware_s1_g08_02 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  static constexpr uint8_t RRPV_MAX = 3;
  static constexpr int SHCT_SIZE = 32;
  static constexpr int SHCT_MAX = 7;
  static constexpr int SHCT_THRESHOLD = 4;

  std::vector<uint8_t> rrpv; // per-block RRPV (2 bits logically)
  std::vector<uint8_t> sig;  // per-block PC signature (5 bits logically)
  std::array<uint8_t, SHCT_SIZE> shct{};

  static uint8_t get_signature(champsim::address ip);

public:
  explicit cand_aware_s1_g08_02(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
};

#endif
