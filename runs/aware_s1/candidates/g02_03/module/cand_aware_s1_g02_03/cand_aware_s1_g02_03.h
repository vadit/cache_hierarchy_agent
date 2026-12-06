#ifndef CAND_AWARE_S1_G02_03_H
#define CAND_AWARE_S1_G02_03_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g02_03 : public champsim::modules::replacement {
private:
  uint8_t& get_rrpv(long set, long way);
  uint8_t& get_reprieved(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384; // 2^14
  static constexpr uint8_t SHCT_MAX = 7;

  // Fixed-size, small SHIP sampler (independent of NUM_SET/NUM_WAY) so storage
  // stays bounded regardless of cache geometry.
  static constexpr std::size_t SAMPLER_SETS = 256;
  static constexpr std::size_t SAMPLER_WAYS = 8;
  static constexpr std::size_t SAMPLER_ENTRIES = SAMPLER_SETS * SAMPLER_WAYS;

  struct cand_aware_s1_g02_03_SAMPLER_ENTRY {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;    // truncated block address
    uint16_t ip_sig = 0; // = SHCT index used when this entry was inserted
  };

  long NUM_SET, NUM_WAY;

  // read-only view into upper-level (L2/L1) residency/reuse state
  champsim::hierarchy_view view;

  // per-block RRPV (conceptually 2 bits) and reprieve flag (1 bit)
  std::vector<uint8_t> rrpv_values;
  std::vector<uint8_t> reprieved_flag;

  // SHIP signature history counter table, per CPU
  std::vector<std::array<uint8_t, SHCT_SIZE>> SHCT;

  // fixed-size sampler + FIFO victim pointer per sampler set
  std::vector<cand_aware_s1_g02_03_SAMPLER_ENTRY> sampler;
  std::array<uint8_t, SAMPLER_SETS> sampler_fifo_ptr{};

  explicit cand_aware_s1_g02_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
