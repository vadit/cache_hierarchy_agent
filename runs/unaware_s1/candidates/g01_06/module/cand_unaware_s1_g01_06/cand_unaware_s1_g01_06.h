#ifndef CAND_UNAWARE_S1_G01_06_H
#define CAND_UNAWARE_S1_G01_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g01_06 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  // Per-block state
  std::vector<uint8_t> rrpv;      // 2-bit RRPV, stored in uint8_t
  std::vector<uint8_t> block_sig; // 5-bit signature, stored in uint8_t

  // Signature history counter table (SHCT): 32 entries, 3-bit saturating counters
  static constexpr int SHCT_SIZE = 32;
  std::array<uint8_t, SHCT_SIZE> shct{};

  // DRRIP set-dueling
  uint16_t psel = 512; // 10-bit saturating counter, midpoint start
  uint32_t lfsr_state = 0xACE1u;

  static constexpr uint8_t MAX_RRPV = 3;

  uint32_t compute_signature(champsim::address ip, access_type type) const;
  bool is_srrip_leader(long set) const;
  bool is_brrip_leader(long set) const;
  bool rand_rare_event(); // returns true with probability 1/32

public:
  explicit cand_unaware_s1_g01_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                   champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
  void replacement_final_stats();
};

#endif
