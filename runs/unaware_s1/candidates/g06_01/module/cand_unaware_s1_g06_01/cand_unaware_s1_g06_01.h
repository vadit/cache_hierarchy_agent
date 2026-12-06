#ifndef CAND_UNAWARE_S1_G06_01_H
#define CAND_UNAWARE_S1_G06_01_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g06_01 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // Two candidate stall-counter saturation thresholds, chosen per *region*
  // of sets via local set-dueling trained on real LLC hit/miss outcomes.
  // STALL_AGGR forces a full aging sweep quickly (good for thrash-heavy
  // regions like omnetpp); STALL_PATIENT allows reused blocks to camp
  // longer before being forced to age (good for long-reuse regions like
  // mcf/cactusADM).
  static constexpr uint8_t STALL_AGGR = 3;
  static constexpr uint8_t STALL_PATIENT = 7;

  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;

  // Number of consecutive sets that form one dueling "region". Each region
  // contains exactly one AGGRESSIVE leader set (offset 0) and one PATIENT
  // leader set (offset REGION_SIZE/2); all other sets in the region are
  // followers that adopt whichever threshold is winning *within that
  // region*, rather than a single cache-wide verdict.
  static constexpr long REGION_SIZE = 64;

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
  long NUM_REGIONS;
  uint64_t access_count = 0;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // per-set stall counter bounding how many consecutive "protect reused
  // blocks" aging rounds may occur before a set is forced to fully age
  // (including reused blocks). Its effective saturation point is chosen
  // per-region by the regional PSEL set-dueling mechanism below.
  std::vector<uint8_t> stall_counter;

  // one set-dueling PSEL counter PER REGION of REGION_SIZE consecutive
  // sets, trained directly from real LLC hit/miss outcomes observed in
  // that region's own leader sets. This localizes the adaptive decision
  // instead of forcing every set in the cache to share one global verdict.
  std::vector<uint16_t> PSEL_region;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g06_01(CACHE* cache);

  enum class leader_kind_t { AGGRESSIVE, PATIENT, FOLLOWER };
  leader_kind_t leader_kind(long set) const;
  long region_id(long set) const;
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
