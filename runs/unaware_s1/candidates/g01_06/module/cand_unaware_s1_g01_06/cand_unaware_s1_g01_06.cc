#include "cand_unaware_s1_g01_06.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g01_06::cand_unaware_s1_g01_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), MAX_RRPV),
      block_sig(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0)
{
  shct.fill(3); // neutral starting value (mid of 0-7 range, biased slightly toward dead since 3-bit max is 7)
}

uint32_t cand_unaware_s1_g01_06::compute_signature(champsim::address ip, access_type type) const
{
  if (access_type{type} == access_type::WRITE) {
    return 31; // dedicated bucket for writebacks (ip is not meaningful for these)
  }
  uint64_t raw = ip.to<uint64_t>();
  uint32_t h = static_cast<uint32_t>((raw >> 2) ^ (raw >> 7) ^ (raw >> 13));
  uint32_t sig = h & 0x1Fu;
  return sig;
}

bool cand_unaware_s1_g01_06::is_srrip_leader(long set) const
{
  // every 64th set, offset 0
  return (set % 64) == 0;
}

bool cand_unaware_s1_g01_06::is_brrip_leader(long set) const
{
  // every 64th set, offset 32
  return (set % 64) == 32;
}

bool cand_unaware_s1_g01_06::rand_rare_event()
{
  // simple xorshift32
  lfsr_state ^= lfsr_state << 13;
  lfsr_state ^= lfsr_state >> 17;
  lfsr_state ^= lfsr_state << 5;
  return (lfsr_state & 0x1Fu) == 0; // probability 1/32
}

long cand_unaware_s1_g01_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                   champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto base = static_cast<std::size_t>(set * NUM_WAY);

  long victim = -1;
  while (victim < 0) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] == MAX_RRPV) {
        victim = w;
        break;
      }
    }
    if (victim < 0) {
      for (long w = 0; w < NUM_WAY; ++w) {
        if (rrpv[base + static_cast<std::size_t>(w)] < MAX_RRPV) {
          rrpv[base + static_cast<std::size_t>(w)]++;
        }
      }
    }
  }

  // Train SHCT using the outcome of the block we are about to evict.
  std::size_t idx = base + static_cast<std::size_t>(victim);
  uint8_t sig = block_sig[idx];
  if (sig < SHCT_SIZE) {
    bool was_reused = current_set[victim].valid && current_set[victim].reused;
    if (was_reused) {
      if (shct[sig] < 7) {
        shct[sig]++;
      }
    } else {
      if (shct[sig] > 0) {
        shct[sig]--;
      }
    }
  }

  return victim;
}

void cand_unaware_s1_g01_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  if (hit) {
    if (access_type{type} != access_type::WRITE) {
      auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
      rrpv[idx] = 0;
    }
    return;
  }

  // Miss: use for DRRIP PSEL training in leader sets.
  if (is_srrip_leader(set)) {
    if (psel < 1023) {
      ++psel;
    }
  } else if (is_brrip_leader(set)) {
    if (psel > 0) {
      --psel;
    }
  }
}

void cand_unaware_s1_g01_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
  uint32_t sig = compute_signature(ip, type);
  block_sig[idx] = static_cast<uint8_t>(sig);

  uint8_t ctr = shct[sig];

  uint8_t insertion_rrpv;
  if (ctr >= 6) {
    insertion_rrpv = 0; // strong reuse predicted
  } else if (ctr == 0) {
    insertion_rrpv = MAX_RRPV; // predicted dead, evict fast
  } else {
    // Neutral prediction: fall back to DRRIP set-dueling decision.
    bool use_brrip;
    if (is_srrip_leader(set)) {
      use_brrip = false;
    } else if (is_brrip_leader(set)) {
      use_brrip = true;
    } else {
      use_brrip = (psel >= 512);
    }

    if (use_brrip) {
      insertion_rrpv = rand_rare_event() ? static_cast<uint8_t>(MAX_RRPV - 1) : MAX_RRPV;
    } else {
      insertion_rrpv = static_cast<uint8_t>(MAX_RRPV - 1);
    }
  }

  rrpv[idx] = insertion_rrpv;
}

void cand_unaware_s1_g01_06::replacement_final_stats() {}
