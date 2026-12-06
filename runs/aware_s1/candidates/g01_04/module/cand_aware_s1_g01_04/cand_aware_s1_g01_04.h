#ifndef CAND_AWARE_S1_G01_04_H
#define CAND_AWARE_S1_G01_04_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "address.h"
#include "cache.h"
#include "hierarchy_view.h"
#include "modules.h"

class cand_aware_s1_g01_04 : public champsim::modules::replacement
{
  static constexpr int MAX_RRPV = 3;
  static constexpr int MAX_RETRY = 1;     // number of "reprieve" attempts for upper-resident victims
  static constexpr int SIG_BITS = 5;
  static constexpr int SIG_TABLE_SIZE = 1 << SIG_BITS; // 32
  static constexpr int SHCT_MAX = 7;      // 3-bit saturating counter
  static constexpr int SHCT_HOT_THRESH = 4;

  long NUM_SET;
  long NUM_WAY;

  champsim::hierarchy_view view;

  std::vector<uint8_t> rrpv;  // per block, NUM_SET*NUM_WAY
  std::vector<uint8_t> sig;   // per block, NUM_SET*NUM_WAY
  std::array<uint8_t, SIG_TABLE_SIZE> shct{}; // global signature history counter table

  inline uint8_t& rrpv_at(long set, long way) { return rrpv[static_cast<std::size_t>(set) * NUM_WAY + way]; }
  inline uint8_t& sig_at(long set, long way) { return sig[static_cast<std::size_t>(set) * NUM_WAY + way]; }

  static uint8_t hash_ip(champsim::address ip);

public:
  explicit cand_aware_s1_g01_04(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
};

#endif
