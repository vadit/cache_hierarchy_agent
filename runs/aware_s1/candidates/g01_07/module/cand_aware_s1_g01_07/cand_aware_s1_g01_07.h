#ifndef CAND_AWARE_S1_G01_07_H
#define CAND_AWARE_S1_G01_07_H

#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g01_07 : public champsim::modules::replacement
{
  static constexpr uint8_t RRPV_MAX = 3;
  static constexpr uint8_t RRPV_INSERT_DEMAND = 2; // RRPV_MAX - 1
  static constexpr uint8_t RRPV_INSERT_PREFETCH = 3; // RRPV_MAX

  const long NUM_SET;
  const long NUM_WAY;

  std::vector<uint8_t> rrpv; // NUM_SET * NUM_WAY, values 0..3

  champsim::hierarchy_view view;

  std::size_t idx(long set, long way) const
  {
    return static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);
  }

public:
  explicit cand_aware_s1_g01_07(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                    champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif // CAND_AWARE_S1_G01_07_H
