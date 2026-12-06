#ifndef CAND_AWARE_S1_G03_03_H
#define CAND_AWARE_S1_G03_03_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/fwcounter.h"
#include "hierarchy_view.h"

class cand_aware_s1_g03_03 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;                  // 2-bit RRPV
  static constexpr unsigned SIG_BITS = 5;
  static constexpr std::size_t SIG_SIZE = 1u << SIG_BITS; // 32 entries
  static constexpr unsigned PROTECT_THRESHOLD = 4;   // out of 0..7 (3-bit counter)

  long NUM_SET;
  long NUM_WAY;

  // per-block state
  std::vector<uint8_t> rrpv_;   // 2 bits meaningful, size NUM_SET*NUM_WAY
  std::vector<uint8_t> sig_;    // 5 bits meaningful, size NUM_SET*NUM_WAY

  // PC-signature -> reuse prediction table (3-bit saturating counters)
  std::array<champsim::msl::fwcounter<3>, SIG_SIZE> SHCT{};

  // read-only cross-level view (L2/L1 residency & re-reference)
  champsim::hierarchy_view view;

  explicit cand_aware_s1_g03_03(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);

  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);

  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);

  void replacement_final_stats();

private:
  [[nodiscard]] std::size_t idx(long set, long way) const { return static_cast<std::size_t>(set * NUM_WAY + way); }
  [[nodiscard]] static std::size_t sig_hash(champsim::address ip);
};

#endif
