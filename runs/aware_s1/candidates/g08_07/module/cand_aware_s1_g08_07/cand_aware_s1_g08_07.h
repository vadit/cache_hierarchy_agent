#ifndef CAND_AWARE_S1_G08_07_H
#define CAND_AWARE_S1_G08_07_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g08_07 : public champsim::modules::replacement {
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

  // Set-dueling constants for choosing between two SHCT->budget mapping
  // functions ("A" = conservative/parent, "B" = generous toward mid/high
  // confidence counters). Leader sets are selected via a fixed modulus so
  // no per-set storage is needed; followers use the PSEL majority vote.
  static constexpr long LEADER_STRIDE = 64;
  static constexpr long LEADER_A_OFFSET = 0;
  static constexpr long LEADER_B_OFFSET = 32;
  static constexpr int PSEL_BITS = 10;
  static constexpr int PSEL_MAX = (1 << PSEL_BITS) - 1;
  static constexpr int PSEL_HALF = PSEL_MAX / 2;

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
  int psel = PSEL_HALF; // policy-select counter for the budget-mapping duel

  champsim::hierarchy_view view;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // Per-block "remaining cross-level reprieve budget", 2 bits (0..3).
  std::vector<uint8_t> reprieve_budget;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g08_07(CACHE* cache);

  // 0 = leader for mapping A, 1 = leader for mapping B, 2 = follower
  int get_set_type(long set) const;
  static int compute_budget_A(int counter_val);
  static int compute_budget_B(int counter_val);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
