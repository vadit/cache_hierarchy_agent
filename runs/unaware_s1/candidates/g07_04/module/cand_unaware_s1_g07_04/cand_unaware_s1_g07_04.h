#ifndef CAND_UNAWARE_S1_G07_04_H
#define CAND_UNAWARE_S1_G07_04_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g07_04 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 2048;
  static constexpr unsigned SHCT_MAX = 7;        // 3-bit saturating counter
  static constexpr unsigned HOT_THRESHOLD = 2;    // SHCT value below this => predicted "hot"/live signature
  static constexpr std::size_t SAMPLER_SIZE = 1024;

  struct cand_unaware_s1_g07_04_sampler_entry {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;        // partial address tag for matching
    uint16_t shct_idx = 0;   // SHCT index used when this entry was installed
  };

  long NUM_SET;
  long NUM_WAY;

  std::vector<uint8_t> rrpv_values; // logically 2 bits each
  std::vector<uint8_t> hot_bit;     // logically 1 bit each
  std::array<uint8_t, SHCT_SIZE> SHCT{}; // saturating counters, logically 3 bits each
  std::array<cand_unaware_s1_g07_04_sampler_entry, SAMPLER_SIZE> sampler{};

  explicit cand_unaware_s1_g07_04(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

private:
  int get_rrpv(long set, long way) const;
  void set_rrpv(long set, long way, int value);
  bool get_hot(long set, long way) const;
  void set_hot(long set, long way, bool value);

  static std::size_t sampler_index(champsim::address full_addr);
  static uint16_t sampler_tag(champsim::address full_addr);
  static std::size_t shct_index(champsim::address ip);
};

#endif
