#ifndef CAND_UNAWARE_S1_G04_06_H
#define CAND_UNAWARE_S1_G04_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g04_06 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr uint8_t SHCT_MAX = 7;   // 3-bit saturating counter
  static constexpr int SIG_BITS = 5;
  static constexpr std::size_t SHCT_SIZE = 1u << SIG_BITS; // 32 entries

  long NUM_SET;
  long NUM_WAY;

  // per-block state
  std::vector<uint8_t> rrpv_values;   // 2 bits used, size NUM_SET*NUM_WAY
  std::vector<uint8_t> sig_values;    // 5 bits used, size NUM_SET*NUM_WAY

  // signature history counter table (global, single core)
  std::array<uint8_t, SHCT_SIZE> SHCT{};

  explicit cand_unaware_s1_g04_06(CACHE* cache);

  uint8_t& get_rrpv(long set, long way);
  uint8_t& get_sig(long set, long way);

  static uint32_t compute_sig(champsim::address ip);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);

  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);

  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
};

#endif
