#ifndef CAND_AWARE_S1_G08_06_H
#define CAND_AWARE_S1_G08_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_aware_s1_g08_06 : public champsim::modules::replacement
{
  static constexpr uint8_t maxRRPV = 3;
  static constexpr std::size_t SIG_BITS = 5;
  static constexpr std::size_t SIG_TABLE_SIZE = 1u << SIG_BITS; // 32 entries
  static constexpr uint8_t SHCT_MAX = 3;
  static constexpr uint8_t SHCT_THRESHOLD = 2; // predict reuse if >= this

  const long NUM_SET;
  const long NUM_WAY;

  std::vector<uint8_t> rrpv;             // per-block RRPV, 2 bits logically
  std::vector<uint8_t> sig;              // per-block stored PC signature, 5 bits logically
  std::array<uint8_t, SIG_TABLE_SIZE> shct; // signature history counter table, 2 bits each

  static uint8_t hash_ip(champsim::address ip);

public:
  explicit cand_aware_s1_g08_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                   champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
