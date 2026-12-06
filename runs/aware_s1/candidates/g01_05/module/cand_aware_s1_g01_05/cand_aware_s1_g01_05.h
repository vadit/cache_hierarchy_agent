#ifndef CAND_AWARE_S1_G01_05_H
#define CAND_AWARE_S1_G01_05_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g01_05 : public champsim::modules::replacement
{
  static constexpr int SIG_BITS = 5;
  static constexpr int SIG_TABLE_SIZE = 1 << SIG_BITS; // 32
  static constexpr uint8_t SIG_MASK = SIG_TABLE_SIZE - 1;
  static constexpr uint8_t MAX_RRPV = 3;
  static constexpr uint8_t SHCT_MAX = 7;
  static constexpr int MAX_UPPER_QUERIES = 2;

  long NUM_SET;
  long NUM_WAY;

  champsim::hierarchy_view view;

  std::vector<uint8_t> rrpv;     // per block, 2 bits used
  std::vector<uint8_t> sig;      // per block, 5 bits used
  std::array<uint8_t, SIG_TABLE_SIZE> shct{}; // 3 bits used each

  uint8_t compute_sig(champsim::address ip) const;

public:
  explicit cand_aware_s1_g01_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
