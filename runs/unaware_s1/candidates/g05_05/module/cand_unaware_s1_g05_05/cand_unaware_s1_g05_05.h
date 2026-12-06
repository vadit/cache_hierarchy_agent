#ifndef CAND_UNAWARE_S1_G05_05_H
#define CAND_UNAWARE_S1_G05_05_H

#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"

struct cand_unaware_s1_g05_05 : public champsim::modules::replacement {
public:
  static constexpr int maxRRPV = 3;
  static constexpr int maxSkip = 3; // 2-bit saturating skip counter cap

  long NUM_SET, NUM_WAY;

  // per-block RRPV state, 2 bits per block
  std::vector<int> rrpv_values;
  // per-block bounded "skip aging" counter, 2 bits per block
  std::vector<int> skip_count;

  explicit cand_unaware_s1_g05_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

private:
  int& get_rrpv(long set, long way);
  int& get_skip(long set, long way);
};

#endif
