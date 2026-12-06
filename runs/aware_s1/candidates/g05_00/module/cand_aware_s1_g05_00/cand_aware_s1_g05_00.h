#ifndef CAND_AWARE_S1_G05_00_H
#define CAND_AWARE_S1_G05_00_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g05_00 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  bool is_protect_leader(long set) const;
  bool is_noprotect_leader(long set) const;

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Fixed number of sampled sets for the SHIP training table.
  static constexpr long SAMPLE_SETS = 64;

  // Set-dueling parameters: a small number of leader sets always run the
  // "protect" behaviour, a small number always run "no-protect"; the rest
  // of the sets (followers) pick whichever side the PSEL counter favors.
  static constexpr long LEADER_INTERVAL = 64;
  static constexpr long PROTECT_OFFSET = 0;
  static constexpr long NOPROTECT_OFFSET = 32;
  static constexpr int PSEL_MAX = 1023;
  static constexpr int PSEL_MID = 512;

  // Compact shadow-tag sampler entry used to train the SHCT. Stores only
  // a tag, the SHCT signature that filled it, and a reuse bit.
  struct SAMPLER_class {
    bool valid = false;
    bool used = false;
    uint64_t tag = 0;
    uint16_t sig = 0;
  };

  long NUM_SET, NUM_WAY;
  long sample_rate; // one set out of every `sample_rate` sets is sampled

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<uint8_t> sampler_ptr; // per-sampled-set round-robin pointer
  std::vector<int> rrpv_values;

  // per-block SHIP-predicted liveness bit, set at fill time; gates whether
  // the (expensive, cross-level) protection check is even attempted for a
  // given candidate at eviction time.
  std::vector<bool> ship_live;

  champsim::data::bits sampler_tag_bits;

  // cross-level view (read-only, used to protect still-active upper-level blocks)
  champsim::hierarchy_view view;

  // set-dueling selector between "protect" and "no-protect" eviction logic
  int PSEL;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g05_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
