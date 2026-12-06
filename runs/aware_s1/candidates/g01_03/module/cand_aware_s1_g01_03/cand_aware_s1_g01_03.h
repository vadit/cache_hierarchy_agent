#ifndef CAND_AWARE_S1_G01_03_H
#define CAND_AWARE_S1_G01_03_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

class cand_aware_s1_g01_03 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr unsigned SIG_BITS = 5;
  static constexpr unsigned SIG_SIZE = 1u << SIG_BITS; // 32
  static constexpr unsigned SHCT_BITS = 3;

  long NUM_SET, NUM_WAY;

  std::vector<uint8_t> rrpv_values;             // per-block RRPV (2 bits logically)
  std::vector<uint8_t> sig_values;              // per-block PC signature (5 bits logically)
  std::array<champsim::msl::fwcounter<SHCT_BITS>, SIG_SIZE> SHCT; // small shared reuse predictor

  champsim::hierarchy_view view; // read-only upper-level residency/reuse query

  explicit cand_aware_s1_g01_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);

private:
  std::size_t idx(long set, long way) const { return static_cast<std::size_t>(set * NUM_WAY + way); }
  static uint8_t compute_sig(champsim::address ip)
  {
    uint64_t v = ip.to<uint64_t>();
    uint64_t h = v ^ (v >> 5) ^ (v >> 10);
    return static_cast<uint8_t>(h & (SIG_SIZE - 1));
  }
};

#endif
