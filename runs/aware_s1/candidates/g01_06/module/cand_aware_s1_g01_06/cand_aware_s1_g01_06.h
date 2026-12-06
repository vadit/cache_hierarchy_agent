#ifndef CAND_AWARE_S1_G01_06_H
#define CAND_AWARE_S1_G01_06_H

#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g01_06 : public champsim::modules::replacement
{
  const long NUM_SET;
  const long NUM_WAY;

  static constexpr int RRPV_BITS = 2;
  static constexpr uint8_t RRPV_MAX = (1 << RRPV_BITS) - 1; // 3

  static constexpr int SIG_BITS = 5;
  static constexpr int SIG_SIZE = 1 << SIG_BITS; // 32
  static constexpr uint8_t SIG_MASK = SIG_SIZE - 1;

  static constexpr int SHCT_BITS = 3;
  static constexpr uint8_t SHCT_MAX = (1 << SHCT_BITS) - 1; // 7

  std::vector<uint8_t> rrpv; // NUM_SET*NUM_WAY, values 0..3
  std::vector<uint8_t> sig;  // NUM_SET*NUM_WAY, values 0..31
  std::vector<uint8_t> shct; // SIG_SIZE, values 0..7

  champsim::hierarchy_view view;

  static uint8_t hash_pc(champsim::address ip);

public:
  explicit cand_aware_s1_g01_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
};

#endif
