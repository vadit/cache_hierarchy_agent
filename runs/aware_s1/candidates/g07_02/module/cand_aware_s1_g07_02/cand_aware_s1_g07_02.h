#ifndef CAND_AWARE_S1_G07_02_H
#define CAND_AWARE_S1_G07_02_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g07_02 : public champsim::modules::replacement
{
  const long NUM_SET;
  const long NUM_WAY;
  static constexpr int MAX_RRPV = 3;
  static constexpr int SIG_BITS = 4;
  static constexpr int SIG_TABLE_SIZE = 1 << SIG_BITS; // 16
  static constexpr int SHCT_MAX = 7;
  static constexpr int MAX_TIE_QUERIES = 4;

  std::vector<uint8_t> rrpv;     // NUM_SET*NUM_WAY, 2 bits used
  std::vector<uint8_t> sig;      // NUM_SET*NUM_WAY, 4 bits used
  std::array<uint8_t, SIG_TABLE_SIZE> shct; // 3 bits used each

  champsim::hierarchy_view view;

  [[nodiscard]] long idx(long set, long way) const { return set * NUM_WAY + way; }
  [[nodiscard]] static uint8_t compute_sig(champsim::address ip);

public:
  explicit cand_aware_s1_g07_02(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                   champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
