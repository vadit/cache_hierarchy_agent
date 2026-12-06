#ifndef CAND_UNAWARE_S1_G08_04_H
#define CAND_UNAWARE_S1_G08_04_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "address.h"
#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"

class cand_unaware_s1_g08_04 : public champsim::modules::replacement
{
public:
  // Compact SHIP-lite sampler entry: partial address tag + the SHCT index
  // that was live when this entry was created (so later we can train the
  // correct SHCT counter without storing a full IP).
  struct SampleEntry {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;
    uint16_t shct_idx = 0;
  };

  static constexpr int maxRRPV = 3;
  static constexpr unsigned SHCT_MAX = 7;
  static constexpr unsigned SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr uint8_t STALL_MAX = 3;   // 2-bit saturating per-set counter cap
  static constexpr uint8_t GRACE_MAX = 2;   // 2-bit per-block grace budget
  static constexpr long SAMPLE_RATE = 32;   // sample 1 of every 32 sets

  long NUM_SET;
  long NUM_WAY;
  uint32_t offset_bits;
  long num_sample_groups;

  std::vector<uint8_t> rrpv_values;   // NUM_SET*NUM_WAY, 2-bit SRRIP RRPV
  std::vector<uint8_t> hot_bit;       // NUM_SET*NUM_WAY, 1-bit "SHiP predicted live at fill"
  std::vector<uint8_t> grace_counter; // NUM_SET*NUM_WAY, 2-bit bounded protection budget
  std::vector<uint8_t> stall_counter; // NUM_SET, 2-bit forced-full-age budget

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT; // per-cpu

  std::vector<SampleEntry> sampler; // num_sample_groups*NUM_WAY*NUM_CPUS
  std::vector<uint8_t> rr_ptr;      // num_sample_groups*NUM_CPUS round-robin insertion pointer

  explicit cand_unaware_s1_g08_04(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);

private:
  uint8_t& rrpv_at(long set, long way) { return rrpv_values[static_cast<std::size_t>(set * NUM_WAY + way)]; }
  uint8_t& hot_at(long set, long way) { return hot_bit[static_cast<std::size_t>(set * NUM_WAY + way)]; }
  uint8_t& grace_at(long set, long way) { return grace_counter[static_cast<std::size_t>(set * NUM_WAY + way)]; }

  // Tier 2: strong, indefinite protection (until forced full age).
  // Tier 1: bounded protection, consumes grace budget each time it is used to skip aging.
  // Tier 0: no protection.
  int tier_of(long set, long way, bool reused)
  {
    bool hot = hot_at(set, way) != 0;
    if (reused && hot)
      return 2;
    if (reused != hot) // XOR: exactly one of the two signals is true
      return (grace_at(set, way) > 0) ? 1 : 0;
    return 0;
  }

  uint32_t shct_index(champsim::address ip) const
  {
    return static_cast<uint32_t>(ip.to<uint64_t>() >> 2) % SHCT_PRIME;
  }
};

#endif
