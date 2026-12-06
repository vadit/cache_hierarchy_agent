#ifndef CAND_AWARE_S1_G08_03_H
#define CAND_AWARE_S1_G08_03_H

#include <array>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"
#include "hierarchy_view.h"

struct cand_aware_s1_g08_03 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr int MAX_PROTECT_CHECKS = 2; // bounded number of "second looks" per eviction
  static constexpr long MAX_WAYS_SUPPORTED = 32;

  // ---- set-dueling between reprieve-ON and reprieve-OFF ----
  static constexpr int LEADER_STRIDE = 64; // every 64th set is a leader set
  static constexpr int LEADER_OFFSET_ON = 0;
  static constexpr int LEADER_OFFSET_OFF = LEADER_STRIDE / 2;
  static constexpr int PSEL_MAX = 1023;
  static constexpr int PSEL_INIT = 512;
  int psel = PSEL_INIT;

  bool is_leader_reprieve_on(long set) const { return (set % LEADER_STRIDE) == LEADER_OFFSET_ON; }
  bool is_leader_reprieve_off(long set) const { return (set % LEADER_STRIDE) == LEADER_OFFSET_OFF; }
  bool use_reprieve_for_set(long set) const
  {
    if (is_leader_reprieve_on(set))
      return true;
    if (is_leader_reprieve_off(set))
      return false;
    // psel > init means reprieve-ON leader sets had more misses -> favor OFF
    return psel <= PSEL_INIT;
  }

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

  explicit cand_aware_s1_g08_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
