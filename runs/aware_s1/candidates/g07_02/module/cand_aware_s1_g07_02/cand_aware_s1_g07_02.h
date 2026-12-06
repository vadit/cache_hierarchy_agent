#ifndef CAND_AWARE_S1_G07_02_H
#define CAND_AWARE_S1_G07_02_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g07_02 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieve_budget(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded number of "second looks" per eviction
  static constexpr int BUDGET_MAX = 3;         // max value of the 2-bit reprieve-budget field
  static constexpr uint8_t NEUTRAL_BUDGET = 2; // budget granted to writebacks (no SHiP signal)
  static constexpr long MAX_WAYS_SUPPORTED = 32;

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
  long SAMPLER_WAYS; // reduced associativity for the SHiP sampler, to bound its storage
  uint64_t access_count = 0;

  champsim::hierarchy_view view;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // Per-block "remaining cross-level reprieve budget", 2 bits (0..3).
  // Initialized at fill time from the SHiP SHCT confidence of the inserting
  // IP, decremented each time the block is cross-level-reprieved, and reset
  // to BUDGET_MAX on a genuine LLC hit (since the block has proven useful).
  std::vector<uint8_t> reprieve_budget;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g07_02(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
