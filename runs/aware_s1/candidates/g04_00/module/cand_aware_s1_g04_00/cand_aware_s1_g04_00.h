#ifndef CAND_AWARE_S1_G04_00_H
#define CAND_AWARE_S1_G04_00_H

#include <array>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g04_00 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieved(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Fixed number of sampled sets for the SHIP training table (kept small to
  // stay within the storage budget).
  static constexpr long SAMPLE_SETS = 64;

  // sampler structure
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
  long sample_rate; // one set out of every `sample_rate` sets is sampled
  uint64_t access_count = 0;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;

  // Per-block "already reprieved once" flag: a block can only be spared by
  // the cross-level check once per residency, preventing an L2/L1
  // streaming-touch pattern from rescuing the same line on every eviction
  // sweep forever.
  std::vector<uint8_t> reprieved;

  champsim::data::bits sampler_tag_bits;

  // cross-level view (read-only, used to protect still-active upper-level blocks)
  champsim::hierarchy_view view;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g04_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

  // use this function to print out your own stats at the end of simulation
  // void replacement_final_stats() {}
};

#endif
