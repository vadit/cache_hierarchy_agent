#ifndef CAND_AWARE_S1_G06_07_H
#define CAND_AWARE_S1_G06_07_H

#include <array>
#include <vector>
#include <cstdint>
#include <cstddef>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g06_07 : public champsim::modules::replacement {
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

  // Compact SHiP sampler entry: a 16-bit partial address tag plus the
  // precomputed 14-bit SHCT index of the IP that inserted it, instead of
  // storing the full block address, full IP, and a 64-bit LRU timestamp.
  // This is what makes full set-associativity affordable for the sampler.
  struct cand_aware_s1_g06_07_SamplerEntry {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;
    uint16_t shct_idx = 0;
  };

  long NUM_SET, NUM_WAY;
  long SAMPLER_WAYS; // full associativity for the SHiP sampler

  champsim::hierarchy_view view;

  std::vector<cand_aware_s1_g06_07_SamplerEntry> sampler;
  std::vector<uint8_t> rr_ptr; // round-robin insertion pointer per sampled set
  std::vector<int> rrpv_values;
  std::vector<uint8_t> reprieve_count; // 2-bit saturating counter per block
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g06_07(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
