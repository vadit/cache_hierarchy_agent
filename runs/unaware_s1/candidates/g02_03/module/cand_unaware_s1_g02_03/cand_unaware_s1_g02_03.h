#ifndef CAND_UNAWARE_S1_G02_03_H
#define CAND_UNAWARE_S1_G02_03_H

#include <array>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g02_03 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // set-dueling parameters: leader sets for Policy A (reused-protect
  // tiebreak) and Policy B (plain RRIP tiebreak, ignores reused bit)
  static constexpr long LEADER_MODULUS = 64;
  static constexpr long LEADER_A_OFFSET = 0;
  static constexpr long LEADER_B_OFFSET = 32;
  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_INIT = 512;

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
  uint16_t psel = PSEL_INIT;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g02_03(CACHE* cache);

  [[nodiscard]] bool is_leader_A(long set) const { return (set % LEADER_MODULUS) == LEADER_A_OFFSET; }
  [[nodiscard]] bool is_leader_B(long set) const { return (set % LEADER_MODULUS) == LEADER_B_OFFSET; }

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
