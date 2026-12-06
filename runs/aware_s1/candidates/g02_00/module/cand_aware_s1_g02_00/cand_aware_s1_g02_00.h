#ifndef CAND_AWARE_S1_G02_00_H
#define CAND_AWARE_S1_G02_00_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

class cand_aware_s1_g02_00 : public champsim::modules::replacement
{
  static constexpr uint8_t MAX_RRPV = 3;
  static constexpr int SIG_BITS = 4;
  static constexpr int SIG_TABLE_SIZE = 1 << SIG_BITS; // 16
  static constexpr uint8_t SIG_MASK = SIG_TABLE_SIZE - 1;
  static constexpr uint8_t SHCT_MAX = 7;
  static constexpr uint8_t CREDIT_MAX = 15;
  static constexpr uint8_t CREDIT_INIT = 8;
  static constexpr uint8_t CREDIT_THRESH = 8;
  static constexpr int MAX_QUERIES = 1;

  long NUM_SET;
  long NUM_WAY;

  champsim::hierarchy_view view;

  std::vector<uint8_t> rrpv;           // per block, 2 bits used
  std::vector<uint8_t> sig;            // per block, 4 bits used
  std::vector<uint8_t> reprieve_used;  // per block, 1 bit used (stored as byte for simplicity)
  std::array<uint8_t, SIG_TABLE_SIZE> shct{}; // 3 bits used each
  std::vector<uint8_t> set_credit;     // per set, 4 bits used

  uint8_t compute_sig(champsim::address ip) const;

public:
  explicit cand_aware_s1_g02_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
