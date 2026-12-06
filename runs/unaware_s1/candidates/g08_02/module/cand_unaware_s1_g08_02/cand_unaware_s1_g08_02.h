#ifndef CAND_UNAWARE_S1_G08_02_H
#define CAND_UNAWARE_S1_G08_02_H

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g08_02 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Three candidate stall-counter saturation thresholds, chosen per-set via
  // a 3-way competitive set-dueling mechanism trained on real LLC miss
  // outcomes. This replaces the parent's binary {3,7} duel with {3,5,7},
  // allowing an intermediate "medium patience" choice for traces that are
  // borderline between fast-forcing and slow-forcing aging.
  static constexpr std::array<uint8_t, 3> STALL_THRESH = {3, 5, 7};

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
  // per-set by the 3-way competitive duel below.
  std::vector<uint8_t> stall_counter;

  // 3-way competitive duel: one running miss counter per candidate
  // threshold, each trained only from misses observed in that threshold's
  // leader sets. Followers adopt whichever threshold currently has the
  // fewest misses. Counters periodically halve (decay) once any of them
  // saturates, so the duel can track phase changes.
  std::array<uint16_t, 3> miss_cnt{0, 0, 0};

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g08_02(CACHE* cache);

  enum class leader_kind_t { LOW, MID, HIGH, FOLLOWER };
  leader_kind_t leader_kind(long set) const;
  uint8_t get_stall_max(long set) const;
  void train_miss(int idx);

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
