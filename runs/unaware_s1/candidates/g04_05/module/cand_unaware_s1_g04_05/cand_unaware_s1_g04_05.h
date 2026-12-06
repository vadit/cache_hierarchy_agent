#ifndef CAND_UNAWARE_S1_G04_05_H
#define CAND_UNAWARE_S1_G04_05_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"

class cand_unaware_s1_g04_05 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  // The sampler is deliberately a small, fixed-size structure (independent
  // of the LLC's actual NUM_SET) so that its hardware cost is bounded
  // regardless of cache configuration.
  static constexpr long NUM_SAMPLE_SETS = 64;

  struct cand_unaware_s1_g04_05_sampler_entry {
    bool valid = false;
    bool used = false;
    uint32_t addr_tag = 0; // truncated block-address tag
    uint16_t ip_tag = 0;   // truncated IP tag, also used to index SHCT
    uint8_t last_used = 0; // small wrapping recency counter
  };

  long NUM_SET, NUM_WAY;
  long sample_rate; // sets sampled every `sample_rate` sets
  uint8_t access_count = 0;

  std::vector<cand_unaware_s1_g04_05_sampler_entry> sampler; // NUM_SAMPLE_SETS * NUM_WAY entries

  std::vector<uint8_t> rrpv_values;  // per-block RRPV (values 0..maxRRPV)
  std::vector<uint8_t> recent_reuse; // per-block "has had a hit recently" flag
  long decay_ptr = 0;

  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g04_05(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                               access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                 access_type type, uint8_t hit);

private:
  uint8_t& rrpv_at(long set, long way);
  uint8_t& recent_reuse_at(long set, long way);
  long sample_index(long set) const;
};

#endif
