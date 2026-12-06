#ifndef CAND_AWARE_S1_G08_04_H
#define CAND_AWARE_S1_G08_04_H

#include <array>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g08_04 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieve_cnt(long set, long way);
  uint8_t& get_trust(long set);
  uint8_t get_effective_cap(long set) const;

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr uint8_t MAX_REPRIEVE = 3; // absolute ceiling for the adaptive cap

  // per-set reprieve-trust saturating counter bounds
  static constexpr uint8_t TRUST_MAX = 15;
  static constexpr uint8_t TRUST_INIT = 8;
  static constexpr uint8_t TRUST_LOW_THRESH = 5;   // below this -> cap 1
  static constexpr uint8_t TRUST_HIGH_THRESH = 11; // at/above this -> cap 3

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

  // read-only view into upper-level (L2/L1) residency/reuse state
  champsim::hierarchy_view view;

  uint64_t access_count = 0;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // 2-bit-per-block saturating reprieve counter: counts how many times this
  // resident line has been spared by the cross-level upper-reuse check since
  // it was filled or last had a genuine LLC hit.
  std::vector<uint8_t> reprieve_cnt;
  // per-set 4-bit saturating "reprieve trust" counter: learns, per set,
  // whether past reprieves on that set actually paid off (led to a later
  // LLC hit) or were wasted (the reprieved block was eventually evicted
  // with an un-consumed reprieve credit). Drives the effective per-set
  // reprieve cap used in find_victim.
  std::vector<uint8_t> set_trust;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g08_04(CACHE* cache);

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
