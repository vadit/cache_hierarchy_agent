#ifndef CAND_UNAWARE_S1_G01_07_H
#define CAND_UNAWARE_S1_G01_07_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g01_07 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  static constexpr int MAX_RRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 32; // 5-bit signature space
  static constexpr uint8_t SHCT_MAX = 7;       // 3-bit saturating counter

  std::vector<uint8_t> rrpv; // 2-bit RRPV per block (stored in uint8_t for simplicity)
  std::vector<uint8_t> sig;  // 5-bit PC signature per block, recorded at fill time
  std::array<uint8_t, SHCT_SIZE> SHCT{}; // signature history counter table

  [[nodiscard]] uint8_t get_signature(champsim::address ip) const;

public:
  explicit cand_unaware_s1_g01_07(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
};

#endif
