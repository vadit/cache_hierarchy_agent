#ifndef CAND_AWARE_S1_G05_02_H
#define CAND_AWARE_S1_G05_02_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g05_02 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieved(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded number of "second looks" per eviction sweep
  static constexpr long MAX_WAYS_SUPPORTED = 32;

  // ---- set-dueling between "capped" (one-shot reprieve, Parent A style)
  // and "uncapped" (unlimited reprieve per eviction sweep, Parent B style) ----
  static constexpr int LEADER_MOD = 64;            // every 64 sets contains 1 leader of each type
  static constexpr int LEADER_OFFSET_UNCAPPED = 32;
  static constexpr int PSEL_BITS = 10;
  static constexpr int PSEL_MAX = (1 << PSEL_BITS) - 1;
  static constexpr int PSEL_MID = PSEL_MAX / 2;

  // sampler structure (SHiP-lite)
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
  int PSEL = PSEL_MID;

  champsim::hierarchy_view view;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> reprieved_flags; // one-shot "already reprieved this residency" flag per block
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g05_02(CACHE* cache);

  static bool is_capped_leader(long set) { return (set % LEADER_MOD) == 0; }
  static bool is_uncapped_leader(long set) { return (set % LEADER_MOD) == LEADER_OFFSET_UNCAPPED; }
  bool use_capped_policy(long set) const;

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
