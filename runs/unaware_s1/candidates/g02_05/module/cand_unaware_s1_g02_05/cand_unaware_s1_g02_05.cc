#include "cand_unaware_s1_g02_05.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g02_05::cand_unaware_s1_g02_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), MAX_RRPV),
      sig(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0)
{
  shct.fill(1); // weakly "not reused" initial state
}

uint8_t cand_unaware_s1_g02_05::compute_sig(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13);
  return static_cast<uint8_t>(h & (SIG_SIZE - 1));
}

long cand_unaware_s1_g02_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  std::size_t base = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY);

  // Age all blocks until at least one reaches MAX_RRPV
  while (true) {
    bool found = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] == MAX_RRPV) {
        found = true;
        break;
      }
    }
    if (found)
      break;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] < MAX_RRPV)
        rrpv[base + static_cast<std::size_t>(w)]++;
    }
  }

  // Among ways with MAX_RRPV, prefer one that has never been reused (free "reused" bit)
  long victim_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (rrpv[base + static_cast<std::size_t>(w)] == MAX_RRPV && !current_set[w].reused) {
      victim_way = w;
      break;
    }
  }
  if (victim_way < 0) {
    // All max-RRPV candidates have been reused; just pick the first one
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] == MAX_RRPV) {
        victim_way = w;
        break;
      }
    }
  }
  assert(victim_way >= 0 && victim_way < NUM_WAY);

  // Train the signature table using the outcome of the evicted block
  std::size_t idx = base + static_cast<std::size_t>(victim_way);
  uint8_t s = sig[idx];
  if (current_set[victim_way].reused) {
    if (shct[s] < 3)
      shct[s]++;
  } else {
    if (shct[s] > 0)
      shct[s]--;
  }

  return victim_way;
}

void cand_unaware_s1_g02_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  std::size_t idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);

  uint8_t s = compute_sig(ip);
  sig[idx] = s;

  uint8_t conf = shct[s]; // 0..3, higher = more likely reused
  uint8_t ins_rrpv = static_cast<uint8_t>(MAX_RRPV - conf); // conf3->0 (long life), conf0->3 (fast evict)
  rrpv[idx] = ins_rrpv;
}

void cand_unaware_s1_g02_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  if (hit && access_type{type} != access_type::WRITE) {
    std::size_t idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);
    rrpv[idx] = 0; // promote on demand/prefetch hit
  }
}

void cand_unaware_s1_g02_05::replacement_final_stats() {}
