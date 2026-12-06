#ifndef CAND_UNAWARE_S1_G07_06_H
#define CAND_UNAWARE_S1_G07_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"

struct cand_unaware_s1_g07_06 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_protect(long set, long way);
  uint8_t& get_hot(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr uint8_t CAP_HOT = 3;  // grace cap for blocks whose inserting PC was predicted "live"
                                          // (or whose block has since proven real reuse via promotion)
  static constexpr uint8_t CAP_COLD = 1; // tight grace cap for blocks inserted under a "dead-leaning" PC
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr long SAMPLE_RATE = 32; // sample every 32nd set

  // Small shadow-tag sampler used only to approximately train the SHCT
  // (not used for real eviction decisions). Narrow fields keep storage low.
  class SamplerEntry {
  public:
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;    // partial block-address tag
    uint16_t ip_tag = 0; // partial IP tag of the inserting access
    uint8_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  long sampled_sets = 0;
  uint64_t access_count = 0;

  std::vector<SamplerEntry> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> protect_cnt;
  std::vector<uint8_t> hot_bit;

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g07_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
