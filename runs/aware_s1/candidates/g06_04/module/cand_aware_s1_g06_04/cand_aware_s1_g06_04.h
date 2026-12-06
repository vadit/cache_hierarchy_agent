#ifndef CAND_AWARE_S1_G06_04_H
#define CAND_AWARE_S1_G06_04_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g06_04 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t get_doa(long set, long way);
  void set_doa(long set, long way, uint8_t v);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr uint8_t SHCT_MAX = 3; // 2-bit saturating counter (0..3)

  // Per-block "dead-on-arrival" confidence state, derived from the SHCT
  // counter value at fill time. Used to gate the inclusion-aware eviction
  // reprieve:
  //   DOA_LIVE       -> SHCT predicts reuse; unconditional reprieve, as in
  //                     the parent policy.
  //   DOA_BORDERLINE -> SHCT is one step short of fully "dead"; ambiguous,
  //                     so grant exactly one reprieve, then treat as dead.
  //   DOA_DEAD       -> SHCT counter saturated; never reprieve (this is
  //                     what protects streaming/thrashing traces).
  static constexpr uint8_t DOA_LIVE = 0;
  static constexpr uint8_t DOA_BORDERLINE = 1;
  static constexpr uint8_t DOA_DEAD = 3;

  class SAMPLER_class
  {
  public:
    bool valid = false;
    bool used = false;
    champsim::address address{};
    champsim::address ip{};
    uint64_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  uint64_t access_count = 0;

  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // per-block 2-bit DOA confidence state (see DOA_* constants above)
  std::vector<uint8_t> doa_state;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // per-cpu, per-PC 2-bit saturating SHiP-lite outcome counter
  std::vector<std::array<uint8_t, SHCT_SIZE>> SHCT;

  // read-only view into the upper levels of the hierarchy (L1/L2), used to
  // protect blocks that are still actively used upstream.
  champsim::hierarchy_view view;

  explicit cand_aware_s1_g06_04(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
