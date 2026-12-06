#ifndef CAND_AWARE_S1_G07_00_H
#define CAND_AWARE_S1_G07_00_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g07_00 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_dead(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded number of "second looks" per eviction
  static constexpr long MAX_WAYS_SUPPORTED = 32;
  // Canary escape-valve: roughly 1-in-8 evictions of a "predicted dead" candidate
  // still get the (otherwise skipped) upper-level query, to catch mispredicted
  // hot blocks that the static SHiP tag would have doomed forever.
  static constexpr uint32_t CANARY_MASK = 0x7;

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
  uint64_t access_count = 0;
  uint32_t evict_count = 0;

  champsim::hierarchy_view view;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> predicted_dead; // 1 bit of info per block, stored in a byte: SHiP predicts this block will not be reused in the LLC
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g07_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
