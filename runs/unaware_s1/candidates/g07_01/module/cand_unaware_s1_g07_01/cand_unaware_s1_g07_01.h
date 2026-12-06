#ifndef CAND_UNAWARE_S1_G07_01_H
#define CAND_UNAWARE_S1_G07_01_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/bits.h"
#include "msl/stat_methods.h"

struct cand_unaware_s1_g07_01 : public champsim::modules::replacement {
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

  // The cache is split into independent dueling regions so that one
  // region's miss behaviour (e.g. a heavy-miss mcf-like region) cannot
  // determine the protection cap chosen for an unrelated region (e.g. an
  // omnetpp/wrf-like region that wants the opposite setting).
  static constexpr long NUM_REGIONS = 16;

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
  long REGION_SIZE = 1;
  uint64_t access_count = 0;

  // sampler
  std::vector<SAMPLER_class> sampler;
  std::vector<int> rrpv_values;
  std::vector<uint8_t> protect_cnt; // per-block aging-skip grace counter for "reused" blocks
  champsim::msl::categorizer<long> set_categorizer;
  champsim::data::bits sampler_tag_bits;

  // One independent PSEL per region, trained only from the leader sets
  // that live inside that region.
  std::vector<uint16_t> PSEL;

  // prediction table structure
  std::vector<std::array<champsim::msl::fwcounter<champsim::msl::lg2(SHCT_MAX + 1)>, SHCT_SIZE>> SHCT;

  explicit cand_unaware_s1_g07_01(CACHE* cache);

  enum class leader_kind_t { TIGHT, LOOSE, FOLLOWER };
  leader_kind_t leader_kind(long set) const;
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
