#ifndef CAND_AWARE_S1_G01_06_H
#define CAND_AWARE_S1_G01_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g01_06 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  // per-block state
  std::vector<uint8_t> rrpv;  // 2-bit RRPV, stored in uint8_t for simplicity
  std::vector<uint8_t> sig;   // 5-bit PC signature per block

  // PC-indexed signature history counter table (3-bit saturating counters)
  static constexpr int SHCT_SIZE = 32;
  std::array<uint8_t, SHCT_SIZE> shct{};

  champsim::hierarchy_view view;

  static constexpr uint8_t RRPV_MAX = 3;
  static constexpr uint8_t SHCT_MAX = 7;
  static constexpr uint8_t SHCT_LIVE_THRESHOLD = 4;
  static constexpr int MAX_UPPER_QUERIES = 4;

  [[nodiscard]] inline std::size_t idx(long set, long way) const { return static_cast<std::size_t>(set * NUM_WAY + way); }

  static uint8_t make_signature(champsim::address ip);

public:
  explicit cand_aware_s1_g01_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
