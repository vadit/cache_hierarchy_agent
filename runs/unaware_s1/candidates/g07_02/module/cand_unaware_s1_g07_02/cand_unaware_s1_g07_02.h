#ifndef CAND_UNAWARE_S1_G07_02_H
#define CAND_UNAWARE_S1_G07_02_H

#include <array>
#include <vector>
#include <cstdint>

#include "cache.h"
#include "modules.h"
#include "msl/fwcounter.h"

class cand_unaware_s1_g07_02 : public champsim::modules::replacement
{
public:
  static constexpr int maxRRPV = 3;
  static constexpr uint8_t PROTECT_HARD_MAX = 3;  // hard saturation point for the 2-bit grace counter
  static constexpr uint8_t PROTECT_CAP_TIGHT = 1; // aggressive aging cap (omnetpp-like)
  static constexpr uint8_t PROTECT_CAP_LOOSE = 3; // lenient aging cap (mcf-like)

  static constexpr int SHIP_SIG_BITS = 6;
  static constexpr std::size_t SHCT_SIZE = 1u << SHIP_SIG_BITS; // 64 entries
  static constexpr unsigned SHCT_MASK = static_cast<unsigned>(SHCT_SIZE - 1);

  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;
  static constexpr long LEADER_SPACING = 64; // 1 tight + 1 loose leader set per 64 sets

  static constexpr long SAMPLE_SETS = 64;              // number of sampled rows (budget-friendly)
  static constexpr unsigned SAMPLE_TAG_BITS = 16;       // partial address tag width in the sampler
  static constexpr uint32_t SAMPLE_TAG_MASK = (1u << SAMPLE_TAG_BITS) - 1u;
  static constexpr uint8_t SAMPLE_LRU_MAX = 15;         // 4-bit recency counter in the sampler

  struct cand_unaware_s1_g07_02_SampleEntry {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;
    uint8_t sig = 0;
    uint8_t lru = 0;
  };

  long NUM_SET, NUM_WAY;
  long sample_interval = 1; // sample every Nth set
  long n_samples = 0;       // number of sampled rows actually allocated

  uint16_t PSEL = PSEL_MID;

  std::vector<int> rrpv_values;
  std::vector<uint8_t> protect_cnt;      // per-block aging-skip grace counter for "reused" blocks
  std::vector<uint8_t> pending_victim_reused; // per-set: was the most recent eviction of a reused block?

  std::vector<cand_unaware_s1_g07_02_SampleEntry> sampler; // small SHiP-lite sampler (only a few sets)
  std::array<champsim::msl::fwcounter<3>, SHCT_SIZE> SHCT; // 3-bit saturating "dead-block" counters

  explicit cand_unaware_s1_g07_02(CACHE* cache);

  int& get_rrpv(long set, long way);
  uint8_t& get_protect(long set, long way);

  bool is_tight_leader(long set) const;
  bool is_loose_leader(long set) const;
  uint8_t get_cap(long set) const;
  void train_psel(long set, uint8_t hit);

  static uint8_t ship_sig(champsim::address ip);
  long sample_row_for_set(long set) const; // -1 if this set is not sampled
  void sampler_train(long set, champsim::address full_addr, champsim::address ip);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                   champsim::address full_addr, access_type type);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                              access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                access_type type, uint8_t hit);
};

#endif
