#ifndef CAND_UNAWARE_S1_G02_02_H
#define CAND_UNAWARE_S1_G02_02_H

#include <array>
#include <cstdint>
#include <vector>

#include "access_type.h"
#include "address.h"
#include "cache.h"
#include "modules.h"

class cand_unaware_s1_g02_02 : public champsim::modules::replacement
{
public:
  static constexpr int MAX_RRPV = 3;
  static constexpr int SHCT_BITS = 3;
  static constexpr int SHCT_MAX = (1 << SHCT_BITS) - 1; // 7
  static constexpr std::size_t SHCT_SIZE = 16384;        // == 2^SAMPLER_SIG_BITS

  static constexpr int SAMPLE_SET_STRIDE = 32; // every 32nd set is sampled for SHIP training
  static constexpr int SAMPLER_TAG_BITS = 16;
  static constexpr uint64_t SAMPLER_TAG_MASK = (1ULL << SAMPLER_TAG_BITS) - 1;
  static constexpr int SAMPLER_SIG_BITS = 14;
  static constexpr uint64_t SAMPLER_SIG_MASK = (1ULL << SAMPLER_SIG_BITS) - 1;

  // Set-dueling parameters for the reused-bit eviction tie-break.
  static constexpr int LEADER_SET_STRIDE = 64;    // every 64th set is a leader
  static constexpr int LEADER_SET_ON_OFFSET = 0;  // leader sets forcing tiebreak ON
  static constexpr int LEADER_SET_OFF_OFFSET = 32; // leader sets forcing tiebreak OFF
  static constexpr uint16_t PSEL_MAX = 1023;
  static constexpr uint16_t PSEL_MID = 512;

  struct cand_unaware_s1_g02_02_SamplerEntry {
    bool valid = false;
    bool used = false;
    uint16_t tag = 0;
    uint16_t sig = 0;
    uint8_t lru = 0; // 0 = MRU, NUM_WAY-1 = LRU (within sampled set)
  };

  long NUM_SET;
  long NUM_WAY;

  std::vector<uint8_t> rrpv;              // per-block RRPV, NUM_SET*NUM_WAY
  std::array<uint8_t, SHCT_SIZE> shct{};  // PC-signature-indexed dead-block confidence counter

  long num_sampled_sets;
  std::vector<cand_unaware_s1_g02_02_SamplerEntry> sampler; // num_sampled_sets * NUM_WAY

  uint16_t psel = PSEL_MID; // set-dueling counter for the reused-bit tie-break

  explicit cand_unaware_s1_g02_02(CACHE* cache);

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                    champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                 champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                               champsim::address victim_addr, access_type type);

private:
  bool is_sampled_set(long set) const { return (set % SAMPLE_SET_STRIDE) == 0; }
  long sampled_set_index(long set) const { return set / SAMPLE_SET_STRIDE; }
  static uint16_t make_sig(champsim::address ip);
  static uint16_t make_tag(champsim::address addr);

  bool is_leader_on(long set) const { return (set % LEADER_SET_STRIDE) == LEADER_SET_ON_OFFSET; }
  bool is_leader_off(long set) const { return (set % LEADER_SET_STRIDE) == LEADER_SET_OFF_OFFSET; }
  bool use_tiebreak_for_set(long set) const;
};

#endif
