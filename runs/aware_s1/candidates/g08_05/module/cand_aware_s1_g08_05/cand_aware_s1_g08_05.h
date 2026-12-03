#ifndef CAND_AWARE_S1_G08_05_H
#define CAND_AWARE_S1_G08_05_H

#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g08_05 : public champsim::modules::replacement
{
  const long NUM_SET;
  const long NUM_WAY;

  static constexpr uint8_t MAX_RRPV = 3;
  static constexpr uint8_t SRRIP_INSERT = 2;

  std::vector<std::vector<uint8_t>> rrpv; // [set][way], 2-bit RRPV stored in uint8_t

  champsim::hierarchy_view view;

public:
  explicit cand_aware_s1_g08_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                    champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
