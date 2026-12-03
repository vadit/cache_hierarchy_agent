#ifndef CAND_AWARE_S1_G06_06_H
#define CAND_AWARE_S1_G06_06_H
#include <vector>
#include <cstdint>
#include "cache.h"
#include "modules.h"
#include "access_type.h"
#include "address.h"
#include "hierarchy_view.h"

class cand_aware_s1_g06_06 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;
  std::vector<uint8_t> rrpv; // 2-bit RRPV per block, stored as uint8_t (0..3)
  champsim::hierarchy_view view;

  static constexpr uint8_t RRPV_MAX = 3;
  static constexpr uint8_t RRPV_INSERT = 2;
  static constexpr uint8_t RRPV_INSERT_PREFETCH = 3;

public:
  explicit cand_aware_s1_g06_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                   champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
