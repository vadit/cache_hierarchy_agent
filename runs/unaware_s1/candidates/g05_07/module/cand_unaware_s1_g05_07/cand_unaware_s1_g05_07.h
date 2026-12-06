#ifndef CAND_UNAWARE_S1_G05_07_H
#define CAND_UNAWARE_S1_G05_07_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g05_07 : public champsim::modules::replacement
{
public:
  static constexpr int MAX_RRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 4096; // 2^12
  static constexpr unsigned SHCT_MAX = 7;        // 3-bit saturating counter
  static constexpr int SAMPLE_SET_STRIDE = 32;   // sample 1 in 32 sets for SHIP training
  static constexpr uint8_t STALE_CAP = 3;        // 2-bit stale counter cap

  struct cand_unaware_s1_g05_07_SamplerEntry {
    bool valid = false;
    bool used = false;
    uint16_t partial_tag = 0; // partial block-address tag (16 bits)
    uint16_t signature = 0;   // PC-derived signature (matches SHCT index width)
    uint8_t lru = 0;          // recency rank within the sampler set (0 = MRU)
  };

  long NUM_SET;
  long NUM_WAY;
  unsigned OFFSET_BITS_ = 6;

  std::vector<uint8_t> rrpv;        // logically 2 bits/entry
  std::vector<uint8_t> stale_count; // logically 2 bits/entry, bounded reused-protection counter

  long num_sampler_sets = 0;
  std::vector<cand_unaware_s1_g05_07_SamplerEntry> sampler;

  std::vector<uint8_t> SHCT; // saturating counters, 0..SHCT_MAX

  explicit cand_unaware_s1_g05_07(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();

private:
  unsigned get_signature(champsim::address ip) const;
  uint16_t compute_partial_tag(champsim::address full_addr) const;
  bool is_sampler_set(long set) const;
  long sampler_set_index(long set) const;
  void sampler_touch(long s_base, long way_idx);
};

#endif
