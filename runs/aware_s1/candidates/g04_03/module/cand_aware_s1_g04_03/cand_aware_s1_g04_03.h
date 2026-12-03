#ifndef CAND_AWARE_S1_G04_03_H
#define CAND_AWARE_S1_G04_03_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g04_03 : public champsim::modules::replacement
{
  const long NUM_SET;
  const long NUM_WAY;

  std::vector<uint8_t> rrpv_; // 2-bit RRPV per block
  std::vector<uint8_t> sig_;  // 5-bit PC signature per block

  static constexpr int SHIP_TABLE_SIZE = 32;
  std::array<uint8_t, SHIP_TABLE_SIZE> ship_table_; // 2-bit saturating counters

  champsim::hierarchy_view view;

  uint8_t hash_ip(champsim::address ip) const;

public:
  explicit cand_aware_s1_g04_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                    champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
