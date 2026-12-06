#ifndef CAND_AWARE_S1_G02_07_H
#define CAND_AWARE_S1_G02_07_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g02_07 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieved(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  // Sample only 1 out of every SAMPLE_RATE sets to keep the SHiP-lite sampler small.
  static constexpr long SAMPLE_RATE = 32;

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

  // sampler (one row of NUM_WAY entries per sampled set, per CPU)
  long SAMPLE_SETS;
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> reprieved_flags; // tracks if a resident block already consumed its one upper-level reprieve
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g02_07(CACHE* cache);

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
