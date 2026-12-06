#ifndef CAND_UNAWARE_S1_G06_03_H
#define CAND_UNAWARE_S1_G06_03_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g06_03 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16000;
  static constexpr unsigned SHCT_PRIME = 15991;
  static constexpr unsigned SHCT_MAX = 7;

  // PSEL set-dueling for the reused-tiebreak policy, now with sticky
  // hysteresis: the follower-set decision only flips when PSEL saturates
  // at a full extreme, and resets to the midpoint on every flip. This
  // filters noise from unrelated miss sources (capacity/compulsory misses)
  // that have nothing to do with the tie-break choice, which would
  // otherwise cause the decision to flicker around the midpoint.
  static constexpr int PSEL_BITS = 12;
  static constexpr int PSEL_MAX = (1 << PSEL_BITS) - 1;
  static constexpr int PSEL_RESET = PSEL_MAX / 2;
  static constexpr long LEADER_MODULUS = 32;

  // compact sampler structure: widened partial tags (24-bit address, 12-bit
  // IP) plus an 8-bit recency counter. Wider tags greatly reduce false
  // matches/aliasing versus the 16-bit tags used previously, while still
  // being far cheaper than full-width tags.
  class SAMPLER_class
  {
  public:
    bool valid = false;
    bool used = false;
    uint32_t address_tag = 0; // 24 meaningful bits
    uint16_t ip_tag = 0;      // 12 meaningful bits
    uint8_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  uint64_t access_count = 0;
  int PSEL = PSEL_RESET;
  bool decision = true; // sticky decision: true = use reused-tiebreak (default, matches best known policy)

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g06_03(CACHE* cache);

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
