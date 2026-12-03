#ifndef CAND_AWARE_S1_G05_00_H
#define CAND_AWARE_S1_G05_00_H

#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g05_00 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  static constexpr uint8_t MAX_RRPV = 3; // 2-bit RRPV
  static constexpr int SIG_BITS = 5;
  static constexpr int SIG_TABLE_SIZE = 1 << SIG_BITS; // 32 entries
  static constexpr uint8_t SHCT_MAX = 7; // 3-bit saturating counter
  static constexpr uint8_t SHCT_THRESHOLD = 4;

  std::vector<uint8_t> rrpv;       // NUM_SET*NUM_WAY, 2 bits used
  std::vector<uint8_t> signature;  // NUM_SET*NUM_WAY, SIG_BITS bits used
  std::vector<uint8_t> shct;       // SIG_TABLE_SIZE, 3 bits used

  champsim::hierarchy_view view;

  uint8_t get_signature(champsim::address ip) const;

public:
  explicit cand_aware_s1_g05_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                    champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
