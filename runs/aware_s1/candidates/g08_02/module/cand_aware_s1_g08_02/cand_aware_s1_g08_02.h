#ifndef CAND_AWARE_S1_G08_02_H
#define CAND_AWARE_S1_G08_02_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g08_02 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieve_budget(long set, long way);
  static uint16_t hash16(uint64_t v);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 3;        // 2-bit saturating counter
  static constexpr int MAX_PROTECT_CHECKS = 2;   // bounded number of "second looks" per eviction
  static constexpr int BUDGET_MAX = 1;           // 1-bit reprieve-budget field (single chance)
  static constexpr uint8_t NEUTRAL_BUDGET = 1;   // budget granted to writebacks (no SHiP signal)
  static constexpr long MAX_WAYS_SUPPORTED = 32;

  // Narrow SHiP sampler entry: hashed (not full) address/IP tags plus a
  // small recency stamp, deliberately kept tiny to fit the storage budget.
  struct SAMPLER_class {
    bool valid = false;
    bool used = false;
    uint16_t addr_tag = 0;
    uint16_t ip_tag = 0;
    uint8_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  long SAMPLER_WAYS; // reduced associativity for the SHiP sampler, to bound its storage
  uint64_t access_count = 0;

  champsim::hierarchy_view view;

  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // Per-block "remaining cross-level reprieve budget", 1 bit (0 or 1).
  // Set at fill time from the SHiP SHCT confidence of the inserting IP
  // (1 = predicted reused -> allowed one cross-level rescue before being
  // evicted; 0 = predicted dead-on-arrival -> no SHiP-granted rescue), and
  // reset to 1 on a genuine LLC hit (the block proved itself useful).
  std::vector<uint8_t> reprieve_budget;
  champsim::msl::categorizer<long> set_categorizer;

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g08_02(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
