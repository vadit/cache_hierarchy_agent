#ifndef CAND_AWARE_S1_G06_05_H
#define CAND_AWARE_S1_G06_05_H

#include <array>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g06_05 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_reprieve_cnt(long set, long way);
  uint8_t& get_set_score(long set);
  int reprieve_cap_for_set(long set) const;
  void bump_score(long set, int delta);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr uint8_t MAX_REPRIEVE_HARD = 3; // absolute cap for the 2-bit counter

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
  // it was filled (and since its last genuine LLC hit). A value > 0 also
  // doubles as "this block was previously reprieved at least once," which we
  // use to attribute credit/blame to the owning set's streaming score,
  // avoiding the need for a separate per-block flag.
  std::vector<uint8_t> reprieve_cnt;

  // 5-bit per-set saturating "streaming score" (0-31, init 16). Incremented
  // when a previously-reprieved block is finally evicted without ever
  // scoring a genuine hit in between (wasted reprieve -> likely streaming
  // set); decremented when a previously-reprieved block does score a
  // genuine hit (productive reprieve -> likely genuinely-reused set). The
  // score sets this set's per-block reprieve cap: high score -> cap 1,
  // low score -> cap 3, otherwise cap 2. This adapts the parent's fixed
  // cap=3 per set, giving mixed-reuse sets (cactusADM) fewer reprieves while
  // genuinely-reused sets (mcf_s/omnetpp) keep more.
  std::vector<uint8_t> set_stream_score;

  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g06_05(CACHE* cache);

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
