#include "cand_unaware_s1_g01_05.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g01_05::cand_unaware_s1_g01_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), static_cast<uint8_t>(MAX_RRPV)),
      sig(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0),
      ship_table(static_cast<std::size_t>(SIG_TABLE_SIZE), static_cast<uint8_t>(CTR_INIT))
{
}

uint32_t cand_unaware_s1_g01_05::compute_sig(champsim::address ip) const
{
  uint64_t raw = ip.to<uint64_t>();
  uint64_t h = (raw >> 2) ^ (raw >> 7) ^ (raw >> 13);
  return static_cast<uint32_t>(h & (SIG_TABLE_SIZE - 1));
}

long cand_unaware_s1_g01_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto base = static_cast<std::size_t>(set * NUM_WAY);

  for (;;) {
    // First pass: prefer a max-RRPV block that was NOT reused (looks truly dead)
    for (long way = 0; way < NUM_WAY; ++way) {
      std::size_t idx = base + static_cast<std::size_t>(way);
      if (rrpv[idx] == MAX_RRPV && !current_set[way].reused) {
        // Train SHiP table: this block was not reused -> reinforce "not reused" prediction
        uint32_t s = sig[idx];
        if (ship_table[s] > 0)
          ship_table[s]--;
        return way;
      }
    }
    // Second pass: fall back to a max-RRPV block even if it was reused
    // (it's still the oldest candidate, but we treat it as a weaker negative signal)
    for (long way = 0; way < NUM_WAY; ++way) {
      std::size_t idx = base + static_cast<std::size_t>(way);
      if (rrpv[idx] == MAX_RRPV) {
        uint32_t s = sig[idx];
        if (current_set[way].reused) {
          if (ship_table[s] < CTR_MAX)
            ship_table[s]++;
        } else {
          if (ship_table[s] > 0)
            ship_table[s]--;
        }
        return way;
      }
    }
    // No block at MAX_RRPV yet: age everyone and retry
    for (long way = 0; way < NUM_WAY; ++way) {
      std::size_t idx = base + static_cast<std::size_t>(way);
      if (rrpv[idx] < MAX_RRPV)
        rrpv[idx]++;
    }
  }
}

void cand_unaware_s1_g01_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  uint32_t s = compute_sig(ip);
  sig[idx] = static_cast<uint8_t>(s);

  if (access_type{type} == access_type::WRITE) {
    // writeback fill: neutral insertion, don't use prediction
    rrpv[idx] = MAX_RRPV - 1;
    return;
  }

  if (ship_table[s] >= CTR_THRESHOLD) {
    // predicted reused: insert near MRU
    rrpv[idx] = 0;
  } else {
    // predicted not reused: insert at distant RRPV
    rrpv[idx] = MAX_RRPV;
  }
}

void cand_unaware_s1_g01_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  if (way >= NUM_WAY) {
    // This was a miss notification only (block not yet in cache); nothing to index.
    return;
  }

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  if (hit && access_type{type} != access_type::WRITE) {
    rrpv[idx] = 0;
  }
}
