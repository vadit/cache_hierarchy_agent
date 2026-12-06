#ifndef CAND_UNAWARE_S1_G08_01_H
#define CAND_UNAWARE_S1_G08_01_H

#include <array>
#include <cstdint>
#include <vector>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/fwcounter.h"
#include "msl/stat_methods.h"

class cand_unaware_s1_g08_01 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;

  // protect-grace counter bounds (per-block)
  static constexpr uint8_t PROTECT_HARD_MAX = 3;
  static constexpr uint8_t PROTECT_CAP_TIGHT = 1;  // aggressive aging cap (omnetpp-like)
  static constexpr uint8_t PROTECT_CAP_LOOSE = 3;  // lenient aging cap (mcf-like)

  // SHiP-lite sampler + SHCT
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;

  // PSEL set-dueling with sticky hysteresis
  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;
  static constexpr uint16_t PSEL_HIGH = 640; // switch followers to LOOSE only above this
  static constexpr uint16_t PSEL_LOW = 384;  // switch followers to TIGHT only below this
  static constexpr long LEADER_SPACING = 64; // 1 tight + 1 loose leader set per 64 sets

  class cand_unaware_s1_g08_01_SAMPLER_class
  {
  public:
    bool valid = false;
    bool used = false;
    uint32_t addr_tag = 0; // truncated block-address tag (24 bits logically)
    uint32_t ip_sig = 0;   // SHCT index derived from IP (14 bits logically)
  };

  long NUM_SET, NUM_WAY;

  uint16_t PSEL = PSEL_MID;
  uint8_t follower_cap = PROTECT_CAP_LOOSE;

  std::vector<int> rrpv_values;
  std::vector<uint8_t> protect_cnt;
  std::vector<uint8_t> last_victim_protect; // per-set: protect_cnt of most recently selected victim

  std::vector<cand_unaware_s1_g08_01_SAMPLER_class> sampler;
  std::vector<uint8_t> sampler_rr_ptr;
  champsim::data::bits sampler_tag_bits;
  champsim::msl::categorizer<long> set_categorizer;

  std::vector<std::array<champsim::msl::fwcounter<3>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g08_01(CACHE* cache);

  int& get_rrpv(long set, long way);
  uint8_t& get_protect(long set, long way);

  bool is_tight_leader(long set) const;
  bool is_loose_leader(long set) const;
  uint8_t get_cap(long set);
  void train_psel(long set, uint16_t weight);

  uint32_t addr_tag_of(champsim::address a) const;
  uint32_t ip_sig_of(champsim::address ip) const;

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

  // void replacement_final_stats() {}
};

#endif
