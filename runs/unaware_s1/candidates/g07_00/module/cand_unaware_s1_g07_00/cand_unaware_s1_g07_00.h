#ifndef CAND_UNAWARE_S1_G07_00_H
#define CAND_UNAWARE_S1_G07_00_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "address.h"
#include "block.h"
#include "cache.h"
#include "champsim.h"
#include "modules.h"

class cand_unaware_s1_g07_00 : public champsim::modules::replacement
{
public:
  explicit cand_unaware_s1_g07_00(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                    champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);
  void replacement_final_stats();

private:
  static constexpr int MAX_RRPV = 3;
  static constexpr int PROTECT_MAX = 3;
  static constexpr std::size_t SHCT_SIZE = 4096; // power of two
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr long SAMPLE_SET_TARGET = 128;
  static constexpr int SAMPLER_TAG_BITS = 10;
  static constexpr uint8_t SAMPLER_LRU_MAX = 15;

  struct cand_unaware_s1_g07_00_sampler_entry {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;
    uint16_t sig = 0;
    uint8_t lru = 0;
  };

  long NUM_SET;
  long NUM_WAY;
  long OFFSET_BITS;
  long sample_interval;
  long num_sample_sets;

  std::vector<uint8_t> rrpv;        // NUM_SET*NUM_WAY, values 0..MAX_RRPV
  std::vector<uint8_t> protect_cnt; // NUM_SET*NUM_WAY, values 0..PROTECT_MAX
  std::vector<cand_unaware_s1_g07_00_sampler_entry> sampler; // num_sample_sets*NUM_WAY
  std::array<uint8_t, SHCT_SIZE> SHCT{};               // 0..SHCT_MAX

  uint8_t& get_rrpv(long set, long way) { return rrpv[static_cast<std::size_t>(set * NUM_WAY + way)]; }
  uint8_t& get_protect(long set, long way) { return protect_cnt[static_cast<std::size_t>(set * NUM_WAY + way)]; }

  unsigned hash_ip(champsim::address ip) const
  {
    uint64_t v = ip.to<uint64_t>();
    uint64_t h = (v >> 2) ^ (v >> 13) ^ (v >> 23);
    return static_cast<unsigned>(h & (SHCT_SIZE - 1));
  }

  uint16_t make_tag(champsim::address addr) const
  {
    uint64_t v = addr.to<uint64_t>() >> OFFSET_BITS;
    return static_cast<uint16_t>(v & ((1u << SAMPLER_TAG_BITS) - 1));
  }
};

#endif
