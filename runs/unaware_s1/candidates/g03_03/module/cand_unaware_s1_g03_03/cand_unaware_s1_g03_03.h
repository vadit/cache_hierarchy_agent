#ifndef CAND_UNAWARE_S1_G03_03_H
#define CAND_UNAWARE_S1_G03_03_H

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"

class cand_unaware_s1_g03_03 : public champsim::modules::replacement
{
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_pred_dead(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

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

  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> pred_dead_values;
  champsim::msl::categorizer<long> set_categorizer;

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g03_03(CACHE* cache);

  static uint16_t get_addr_tag(champsim::address full_addr, unsigned off_bits);
  static uint16_t get_ip_tag(champsim::address ip);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
