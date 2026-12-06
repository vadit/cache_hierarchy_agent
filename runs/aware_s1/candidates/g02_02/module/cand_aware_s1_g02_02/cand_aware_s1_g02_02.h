#ifndef CAND_AWARE_S1_G02_02_H
#define CAND_AWARE_S1_G02_02_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "cache.h"
#include "hierarchy_view.h"
#include "modules.h"
#include "msl/fwcounter.h"

class cand_aware_s1_g02_02 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr std::size_t SIG_BITS = 4;
  static constexpr std::size_t SHCT_SIZE = std::size_t{1} << SIG_BITS; // 16 entries
  static constexpr std::size_t SIG_MASK = SHCT_SIZE - 1;

  long NUM_SET;
  long NUM_WAY;

  champsim::hierarchy_view view;

  std::vector<uint8_t> rrpv_values;     // logically 2 bits/entry
  std::vector<uint8_t> sig_table;       // logically 4 bits/entry
  std::vector<uint8_t> reprieve_used;   // logically 1 bit/entry

  std::vector<std::array<champsim::msl::fwcounter<3>, SHCT_SIZE>> SHCT;

  explicit cand_aware_s1_g02_02(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);

private:
  std::size_t idx(long set, long way) const;
  int get_rrpv(long set, long way) const;
  void set_rrpv(long set, long way, int value);
  std::size_t signature_of(champsim::address ip) const;
  void train_shct(uint32_t cpu, long set, long way, bool reused);
};

#endif
