#ifndef CAND_AWARE_S1_G08_06_H
#define CAND_AWARE_S1_G08_06_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g08_06 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieve_count(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded number of "second looks" per eviction
  static constexpr uint8_t MAX_REPRIEVES = 2;  // cap on reprieves per epoch (between genuine hits / since fill)
  static constexpr long MAX_WAYS_SUPPORTED = 32;
  static constexpr uint8_t DISTRUST_MAX = 3;    // 2-bit saturating counter cap
  static constexpr uint8_t DISTRUST_THRESH = 2; // gate the reprieve mechanism once a set reaches this distrust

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

  // Round-robin pointer used to periodically decay every set's reprieve-
  // distrust counter, one set per LLC access. This gives sets with
  // bursty/intermittent reuse (wrf, omnetpp) a built-in time-based path
  // back to an un-gated state instead of relying solely on a lucky genuine
  // hit to recover, while sets that keep wasting reprieves (mcf_s, lbm,
  // roms_s) re-saturate their distrust faster than the decay can relieve it.
  long decay_ptr = 0;

  champsim::hierarchy_view view;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> reprieve_count; // 2-bit saturating counter per block: number of reprieves used this epoch
  std::vector<uint8_t> distrust;       // 2-bit saturating counter per set: reprieve efficacy tracker
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g08_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
