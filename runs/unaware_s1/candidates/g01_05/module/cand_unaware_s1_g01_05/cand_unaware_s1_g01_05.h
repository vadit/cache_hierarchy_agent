#ifndef CAND_UNAWARE_S1_G01_05_H
#define CAND_UNAWARE_S1_G01_05_H

#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g01_05 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  static constexpr int MAX_RRPV = 3;
  static constexpr int SIG_BITS = 5;
  static constexpr int SIG_TABLE_SIZE = 1 << SIG_BITS; // 32
  static constexpr int CTR_MAX = 7;                    // 3-bit counter
  static constexpr int CTR_INIT = 3;                   // weakly not-reused
  static constexpr int CTR_THRESHOLD = 4;               // predict reused if >= this

  std::vector<uint8_t> rrpv;      // per block, 2 bits logically
  std::vector<uint8_t> sig;       // per block, 5 bits logically
  std::vector<uint8_t> ship_table; // SIG_TABLE_SIZE entries, 3 bits logically

  uint32_t compute_sig(champsim::address ip) const;

public:
  explicit cand_unaware_s1_g01_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                               access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                 access_type type, uint8_t hit);
};

#endif
