#ifndef CAND_UNAWARE_S1_G06_07_H
#define CAND_UNAWARE_S1_G06_07_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g06_07 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Three candidate stall-counter saturation thresholds, chosen per-set via
  // a two-stage set-dueling tournament trained on real LLC hit/miss
  // outcomes. STALL_A forces a full aging sweep quickly (good for
  // thrash-heavy sets like omnetpp); STALL_C allows reused blocks to camp
  // much longer before being forced to age (good for long-reuse sets like
  // mcf/cactusADM); STALL_B is an intermediate choice intended to better
  // capture moderate-reuse sets (wrf/lbm/gromacs) that were previously
  // mis-served by only having the two extremes available.
  static constexpr uint8_t STALL_A = 3;
  static constexpr uint8_t STALL_B = 5;
  static constexpr uint8_t STALL_C = 7;

  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;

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
  // per-set by the two-stage PSEL tournament below.
  std::vector<uint8_t> stall_counter;

  // Two-stage set-dueling tournament counters.
  // PSEL_AB duels threshold-A(3) leader sets against threshold-B(5) leader
  // sets; PSEL_BC duels threshold-B(5) against threshold-C(7).
  uint16_t PSEL_AB = PSEL_MID;
  uint16_t PSEL_BC = PSEL_MID;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g06_07(CACHE* cache);

  enum class leader_kind_t { GROUP_A, GROUP_B, GROUP_C, FOLLOWER };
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
