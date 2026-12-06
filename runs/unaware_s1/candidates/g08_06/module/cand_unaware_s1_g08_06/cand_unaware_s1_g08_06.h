#ifndef CAND_UNAWARE_S1_G08_06_H
#define CAND_UNAWARE_S1_G08_06_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g08_06 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_streak(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 8192;
  static constexpr unsigned SHCT_PRIME = 8191; // Mersenne prime, < SHCT_SIZE
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr uint8_t STREAK_MAX = 3;

  // Two candidate stall-counter saturation thresholds (fit in 2 bits),
  // chosen per-set via set-dueling trained on real LLC hit/miss outcomes
  // rather than a single fixed constant. STALL_AGGR forces a full aging
  // sweep quickly (good for thrash-heavy sets like omnetpp); STALL_PATIENT
  // allows reused blocks to camp longer before being forced to age (good
  // for long-reuse sets like mcf/cactusADM).
  static constexpr uint8_t STALL_AGGR = 1;
  static constexpr uint8_t STALL_PATIENT = 3;

  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;

  // Compact sampler structure: stores only truncated tag/ip hashes and a
  // truncated LRU timestamp instead of full 64-bit addresses, to fit the
  // storage budget while keeping the same SHiP-lite training logic.
  class SAMPLER_class
  {
  public:
    bool valid = false;
    bool used = false;
    uint16_t addr_tag = 0;
    uint16_t ip_tag = 0;
    uint16_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  uint64_t access_count = 0;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  // Per-block hit-streak counter (0..STREAK_MAX): a graded, self-maintained
  // measure of how many times this block has been hit in the LLC since it
  // was filled. Unlike the built-in single-bit `reused` flag, this does not
  // saturate after the first hit, so it can distinguish a block that was
  // hit once from one that is being hit repeatedly (still hot in L1/L2).
  std::vector<uint8_t> hit_streak;
  champsim::msl::categorizer<long> set_categorizer;

  // per-set stall counter bounding how many consecutive "protect reused
  // blocks" aging rounds may occur before a set is forced to fully age
  // (including reused blocks). Its effective saturation point is chosen
  // per-set by the PSEL set-dueling mechanism below.
  std::vector<uint8_t> stall_counter;

  // Records, for each set, the hit-streak value of the most recently
  // selected eviction victim at the time it was chosen. This lets the
  // PSEL trainer weight its update by how costly the observed miss
  // appears to have been, graded rather than binary.
  std::vector<uint8_t> last_victim_streak;

  // set-dueling PSEL counter, trained directly from real LLC hit/miss
  // outcomes observed in a small number of leader sets, weighted by how
  // costly the observed miss appears to have been.
  uint16_t PSEL = PSEL_MID;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g08_06(CACHE* cache);

  enum class leader_kind_t { AGGRESSIVE, PATIENT, FOLLOWER };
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
