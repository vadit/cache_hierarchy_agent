#ifndef CAND_AWARE_S1_G06_00_H
#define CAND_AWARE_S1_G06_00_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g06_00 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieved(long set, long way);
  std::size_t rwt_index(champsim::address addr) const;

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded number of "second looks" per eviction
  static constexpr long MAX_WAYS_SUPPORTED = 32;

  // Reprieve-Waste Table: small global table indexed by a hash of the
  // candidate block's own address. Tracks whether granting a cross-level
  // reprieve to addresses hashing to this bucket has historically paid off
  // (later LLC hit) or been wasted (re-evicted with no intervening hit).
  static constexpr std::size_t RWT_SIZE = 1024;
  static constexpr uint8_t RWT_MAX = 3;
  static constexpr uint8_t RWT_THRESHOLD = 2; // >= this: worth granting a reprieve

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

  champsim::hierarchy_view view;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  // cross-level reprieve feedback state
  std::vector<uint8_t> reprieved_flag;  // per-block: was this block last given a reprieve, awaiting a hit?
  std::vector<uint8_t> RWT;              // global, address-hashed: saturating "reprieve is worthwhile" counter

  explicit cand_aware_s1_g06_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
