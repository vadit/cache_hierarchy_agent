#ifndef CAND_UNAWARE_S1_G03_06_H
#define CAND_UNAWARE_S1_G03_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g03_06 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SAMPLER_SETS = 64;
  static constexpr std::size_t SAMPLER_WAYS = 16;
  static constexpr std::size_t SHCT_SIZE = 8192;
  static constexpr unsigned SHCT_PRIME = 8191;
  static constexpr uint8_t SHCT_MAX = 7; // 3-bit saturating counter

  struct cand_unaware_s1_g03_06_SampleEntry {
    bool valid = false;
    bool used = false;
    uint16_t addr_tag = 0;
    uint16_t ip_tag = 0;
    uint8_t lru = 0; // 0..SAMPLER_WAYS-1, higher = more recently used
  };

  long NUM_SET;
  long NUM_WAY;
  long sample_interval = 1;

  std::vector<uint8_t> rrpv_values; // 2 bits logically, NUM_SET*NUM_WAY entries
  std::array<std::array<cand_unaware_s1_g03_06_SampleEntry, SAMPLER_WAYS>, SAMPLER_SETS> sampler{};
  std::vector<uint8_t> SHCT; // SHCT_SIZE entries, 3-bit values stored in uint8_t

  explicit cand_unaware_s1_g03_06(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                   champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);
  void replacement_final_stats();

private:
  uint8_t& rrpv_at(long set, long way);
};

#endif
