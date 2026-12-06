#ifndef CAND_UNAWARE_S1_G02_00_H
#define CAND_UNAWARE_S1_G02_00_H

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"

class cand_unaware_s1_g02_00 : public champsim::modules::replacement
{
private:
  int& get_rrpv(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  static constexpr int PSEL_BITS = 10;
  static constexpr int PSEL_MAX = (1 << PSEL_BITS) - 1; // 1023
  static constexpr int PSEL_MID = (PSEL_MAX + 1) / 2;    // 512

  // leader-set period: every 64 sets, set%64==0 is a "tiebreak" leader,
  // set%64==32 is a "plain" leader; everything else is a follower.
  static constexpr long LEADER_PERIOD = 64;
  static constexpr long LEADER_TIEBREAK_OFFSET = 0;
  static constexpr long LEADER_PLAIN_OFFSET = 32;

  enum class CANDIDATE_SetType { LEADER_TIEBREAK, LEADER_PLAIN, FOLLOWER };

  class SAMPLER_class
  {
  public:
    bool valid = false;
    bool used = false;
    uint16_t addr_tag = 0;
    uint16_t ip_tag = 0;
    uint8_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  uint64_t access_count = 0;
  unsigned offset_bits = 0;
  int psel = PSEL_MID;

  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  champsim::msl::categorizer<long> set_categorizer;

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g02_00(CACHE* cache);

  static uint16_t get_addr_tag(champsim::address full_addr, unsigned off_bits);
  static uint16_t get_ip_tag(champsim::address ip);

  CANDIDATE_SetType get_set_type(long set) const;
  bool tiebreak_enabled(long set) const;

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
