#ifndef CAND_UNAWARE_S1_G06_06_H
#define CAND_UNAWARE_S1_G06_06_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g06_06 : public champsim::modules::replacement {
private:
  int& get_rrpv(long set, long way);
  uint8_t& get_protect(long set, long way);

public:
  static constexpr int maxRRPV = 3;
  static constexpr uint8_t PROTECT_HARD_MAX = 3; // hard saturation point for the 2-bit grace counter
  static constexpr uint8_t PROTECT_CAP_TIGHT = 1; // aggressive aging cap (omnetpp-like)
  static constexpr uint8_t PROTECT_CAP_LOOSE = 3; // lenient aging cap (mcf-like)
  static constexpr std::size_t SHCT_SIZE = 16384;
  static constexpr unsigned SHCT_PRIME = 16381;
  static constexpr unsigned SHCT_MAX = 7;

  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;
  static constexpr long LEADER_SPACING = 64; // 1 tight + 1 loose leader set per 64 sets; also the region period

  // sampler structure
  class SAMPLER_class
  {
  public:
    bool valid = false;
    bool used = false;
    champsim::address address{};
    champsim::address ip{};
    uint64_t last_used = 0;
  };

  long NUM_SET, NUM_WAY;
  long NUM_REGIONS;
  uint64_t access_count = 0;

  // one PSEL counter per contiguous region of LEADER_SPACING sets, allowing
  // different spatial regions of the address space (which may exhibit
  // different reuse behaviours even within the same workload) to settle on
  // different protection caps independently, instead of being forced to
  // share a single global decision.
  std::vector<uint16_t> PSEL;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> protect_cnt; // per-block aging-skip grace counter for "reused" blocks
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g06_06(CACHE* cache);

  bool is_tight_leader(long set) const;
  bool is_loose_leader(long set) const;
  long region_of(long set) const;
  uint8_t get_cap(long set) const;
  void train_psel(long set, uint8_t hit);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);

  // use this function to print out your own stats at the end of simulation
  // void replacement_final_stats() {}
};

#endif
