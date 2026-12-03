#include "cand_aware_s1_g08_06.h"

#include <cstdint>

cand_aware_s1_g08_06::cand_aware_s1_g08_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      sig(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0)
{
  shct.fill(1); // start at weakly-not-reused (middle-low)
}

uint8_t cand_aware_s1_g08_06::hash_ip(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  // simple xor-fold hash down to SIG_BITS bits
  v ^= (v >> 13);
  v ^= (v >> 7);
  return static_cast<uint8_t>(v & (SIG_TABLE_SIZE - 1));
}

long cand_aware_s1_g08_06::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set,
                                    const champsim::cache_block* current_set, champsim::address /*ip*/,
                                    champsim::address /*full_addr*/, access_type /*type*/)
{
  const std::size_t base = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY);

  // Standard SRRIP victim search: find a block with RRPV == maxRRPV; if none, age all and retry.
  for (;;) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] == maxRRPV) {
        // Train SHCT for the signature of the block we are about to evict, using its
        // ground-truth reuse status observed while it was resident in the LLC.
        uint8_t victim_sig = sig[base + static_cast<std::size_t>(w)];
        if (current_set[w].valid) {
          if (current_set[w].reused) {
            if (shct[victim_sig] < SHCT_MAX) {
              shct[victim_sig]++;
            }
          } else {
            if (shct[victim_sig] > 0) {
              shct[victim_sig]--;
            }
          }
        }
        return w;
      }
    }
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] < maxRRPV) {
        rrpv[base + static_cast<std::size_t>(w)]++;
      }
    }
  }
}

void cand_aware_s1_g08_06::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way,
                                                 champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                 champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (way >= NUM_WAY) {
    return; // miss notification before fill; nothing to update yet
  }

  const std::size_t idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);

  if (hit) {
    rrpv[idx] = 0; // promote on hit
  }
}

void cand_aware_s1_g08_06::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way,
                                               champsim::address /*full_addr*/, champsim::address ip,
                                               champsim::address /*victim_addr*/, access_type type)
{
  const std::size_t idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);

  uint8_t s;
  if (type == access_type::WRITE) {
    // writebacks from L2 carry ip == 0; use a fixed signature bucket for them.
    s = SIG_TABLE_SIZE - 1;
  } else {
    s = hash_ip(ip);
  }
  sig[idx] = s;

  bool predicted_reused = shct[s] >= SHCT_THRESHOLD;
  rrpv[idx] = predicted_reused ? static_cast<uint8_t>(0) : maxRRPV;
}

void cand_aware_s1_g08_06::replacement_final_stats() {}
