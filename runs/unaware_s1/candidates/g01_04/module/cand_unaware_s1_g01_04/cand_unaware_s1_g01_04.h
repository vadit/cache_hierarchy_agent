#ifndef CAND_UNAWARE_S1_G01_04_H
#define CAND_UNAWARE_S1_G01_04_H

#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

struct cand_unaware_s1_g01_04 : public champsim::modules::replacement {
  const long NUM_SET;
  const long NUM_WAY;

  static constexpr uint8_t MAX_RRPV = 3;
  static constexpr std::size_t SIG_BITS = 5;
  static constexpr std::size_t SIG_SIZE = 1u << SIG_BITS; // 32 entries
  static constexpr uint32_t SIG_MASK = static_cast<uint32_t>(SIG_SIZE - 1);

  std::vector<uint8_t> rrpv;  // NUM_SET * NUM_WAY
  std::vector<uint8_t> sig;   // NUM_SET * NUM_WAY (per-block stored signature)
  std::vector<uint8_t> shct;  // SIG_SIZE 2-bit saturating counters

  explicit cand_unaware_s1_g01_04(CACHE* cache);
  cand_unaware_s1_g01_04(CACHE* cache, long sets_, long ways_);

  [[nodiscard]] std::size_t idx(long set, long way) const { return static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way); }
  static uint32_t compute_sig(champsim::address ip);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
};

#endif
