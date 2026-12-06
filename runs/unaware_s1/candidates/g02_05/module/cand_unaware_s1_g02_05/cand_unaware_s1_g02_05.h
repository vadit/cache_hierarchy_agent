#ifndef CAND_UNAWARE_S1_G02_05_H
#define CAND_UNAWARE_S1_G02_05_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g02_05 : public champsim::modules::replacement
{
  long NUM_SET;
  long NUM_WAY;

  // Per-block RRPV (2 bits) and PC-signature (5 bits)
  std::vector<uint8_t> rrpv;
  std::vector<uint8_t> sig;

  // Small PC-signature table: predicts reuse likelihood (2-bit saturating counters)
  static constexpr int SIG_BITS = 5;
  static constexpr int SIG_SIZE = 1 << SIG_BITS; // 32 entries
  std::array<uint8_t, SIG_SIZE> shct;

  static constexpr uint8_t MAX_RRPV = 3;

  uint8_t compute_sig(champsim::address ip) const;

public:
  explicit cand_unaware_s1_g02_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
  void replacement_final_stats();
};

#endif
