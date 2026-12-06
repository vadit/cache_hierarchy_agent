#ifndef CAND_AWARE_S1_G07_06_H
#define CAND_AWARE_S1_G07_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g07_06 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieve_budget(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;

  // Simple explicit 3-bit saturating counter (0..7). We implement our own
  // instead of relying on champsim::msl::fwcounter's possibly-opaque API, so
  // that we can cheaply read back the raw value for confidence tiering.
  struct cand_aware_s1_g07_06_SatCounter {
    uint8_t val = 0;
    static constexpr uint8_t MAXV = 7;
    void inc() { if (val < MAXV) ++val; }
    void dec() { if (val > 0) --val; }
    [[nodiscard]] uint8_t value() const { return val; }
    [[nodiscard]] bool is_max() const { return val == MAXV; }
  };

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

  // read-only view into upper-level (L2/L1) residency/reuse state
  champsim::hierarchy_view view;

  // sampler state
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;

  // Per-block reprieve budget (2 bits): how many more times this resident
  // line may be spared from eviction by the cross-level upper-reuse check.
  // Initialised at fill time (and refreshed on every genuine LLC hit) from
  // the filling/hitting PC's current SHiP confidence (SHCT value), instead
  // of a fixed constant as in the parent policy: PCs whose lines reliably
  // die without reuse get budget 0 (no cross-level query is even issued),
  // while PCs with historically strong reuse get up to 3 reprieves.
  std::vector<uint8_t> reprieve_budget;

  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  uint64_t access_count = 0;

  std::vector<std::array<cand_aware_s1_g07_06_SatCounter, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g07_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

  [[nodiscard]] static uint8_t tier_cap(uint8_t shct_val);
};

#endif
