#ifndef CAND_UNAWARE_S1_G08_07_H
#define CAND_UNAWARE_S1_G08_07_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g08_07 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Three candidate stall-counter saturation thresholds, chosen per-set via
  // a 3-way competitive set-dueling scheme trained on real LLC miss
  // outcomes, rather than a single fixed constant or a binary choice.
  // STALL_SHORT forces a full aging sweep quickly (good for thrash-heavy
  // sets like omnetpp); STALL_MED is an intermediate option for sets with
  // moderate reuse (wrf, lbm, gromacs, cactusADM); STALL_LONG allows
  // reused blocks to camp much longer (good for mcf-style long-reuse
  // sets).
  static constexpr uint8_t STALL_SHORT = 3;
  static constexpr uint8_t STALL_MED = 5;
  static constexpr uint8_t STALL_LONG = 7;

  static constexpr uint16_t MISS_CNT_MAX = 1023;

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

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // per-set stall counter bounding how many consecutive "protect reused
  // blocks" aging rounds may occur before a set is forced to fully age
  // (including reused blocks). Its effective saturation point is chosen
  // per-set by the 3-way leader-set dueling mechanism below.
  std::vector<uint8_t> stall_counter;

  // Three independent saturating miss counters, one per leader group
  // (short/medium/long threshold). Incremented on a real LLC miss
  // observed in that group's leader sets; all three are halved together
  // whenever any one saturates, to keep the comparison recency-weighted.
  std::array<uint16_t, 3> miss_cnt{0, 0, 0};

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g08_07(CACHE* cache);

  enum class leader_kind_t { SHORT_LEADER, MED_LEADER, LONG_LEADER, FOLLOWER };
  leader_kind_t leader_kind(long set) const;
  uint8_t get_stall_max(long set) const;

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
