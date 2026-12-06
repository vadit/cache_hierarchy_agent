#ifndef CAND_AWARE_S1_G07_05_H
#define CAND_AWARE_S1_G07_05_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g07_05 : public champsim::modules::replacement {
public:
  static constexpr int maxRRPV = 3;

  static constexpr std::size_t SHCT_SIZE = 16384; // 14-bit index
  static constexpr uint8_t SHCT_MAX = 3;          // 2-bit saturating counter

  // Per-block DOA (dead-on-arrival) confidence state, derived from SHCT.
  //  LIVE       -> SHCT predicts reuse; unconditional reprieve.
  //  BORDERLINE -> SHCT one step short of saturation; first reprieve is
  //                granted unconditionally, then transitions to BORDERLINE2.
  //  BORDERLINE2-> already used its first reprieve once; a second (final)
  //                reprieve is only granted if this set's recent reprieve
  //                history (credit) has been net-positive.
  //  DEAD       -> SHCT saturated; never reprieved (saves queries too).
  static constexpr uint8_t DOA_LIVE = 0;
  static constexpr uint8_t DOA_BORDERLINE = 1;
  static constexpr uint8_t DOA_BORDERLINE2 = 2;
  static constexpr uint8_t DOA_DEAD = 3;

  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded "second looks" per eviction
  static constexpr long MAX_WAYS_SUPPORTED = 32;

  static constexpr int CREDIT_MIN = -8;
  static constexpr int CREDIT_MAX = 7;
  static constexpr int CREDIT_THRESHOLD = 0; // gate for the second borderline reprieve

  static constexpr unsigned SAMPLE_RATE = 32; // sample every 32nd set

  long NUM_SET, NUM_WAY;
  uint8_t access_ts = 0; // truncated global timestamp for sampler recency

  champsim::hierarchy_view view;

  // per-block state
  std::vector<int8_t> rrpv_values;
  std::vector<uint8_t> doa_state;
  std::vector<uint8_t> reprieved; // bool, but kept as uint8_t for clarity

  // per-set reprieve outcome credit
  std::vector<int8_t> set_credit;

  // SHiP outcome table (2-bit saturating counters)
  std::vector<uint8_t> SHCT;

  // SHiP-lite training sampler
  struct SamplerEntry {
    bool valid = false;
    bool used = false;
    uint16_t addr_tag = 0; // 12 meaningful bits
    uint16_t ship_idx = 0; // 14 meaningful bits
    uint8_t last_used = 0;
  };
  long num_sample_sets = 0;
  std::vector<SamplerEntry> sampler;

  explicit cand_aware_s1_g07_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);

private:
  static std::size_t compute_ship_idx(champsim::address ip);
  static uint16_t compute_addr_tag(champsim::address addr);
  int clamp_credit(int v) const;
};

#endif
