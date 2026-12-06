#ifndef CAND_AWARE_S1_G06_03_H
#define CAND_AWARE_S1_G06_03_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g06_03 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieved(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Sampled sets for the SHIP training table. Reduced from the parent's
  // 128 back to 64 to make room for the per-block "already-reprieved"
  // flag, which was found to matter more for geomean than sampler size.
  static constexpr long SAMPLE_SETS = 64;

  // Set-dueling parameters that decide, per-set, whether the cross-level
  // ("still hot upstream") query is even attempted before committing to an
  // SRRIP/SHIP victim.
  static constexpr long DUEL_PERIOD = 64;
  static constexpr long QUERY_LEADER_OFFSET = 0;
  static constexpr long NOQUERY_LEADER_OFFSET = 32;
  static constexpr int PSEL_BITS = 10;
  static constexpr int PSEL_MAX = (1 << PSEL_BITS) - 1;
  static constexpr int PSEL_MID = 1 << (PSEL_BITS - 1);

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
  int psel = PSEL_MID;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // Per-block one-shot "already reprieved" flag: a block that was spared
  // from eviction once via an upstream-hot cross-level query cannot be
  // spared again until it earns a genuine LLC hit (reset) or is refilled.
  std::vector<uint8_t> reprieved_flag;
  champsim::data::bits sampler_tag_bits;

  // cross-level view (read-only, used to protect still-active upper-level blocks)
  champsim::hierarchy_view view;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g06_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

private:
  bool is_query_leader(long set) const { return (set % DUEL_PERIOD) == QUERY_LEADER_OFFSET; }
  bool is_noquery_leader(long set) const { return (set % DUEL_PERIOD) == NOQUERY_LEADER_OFFSET; }
  bool use_cross_level_query(long set) const;
};

#endif
