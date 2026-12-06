#include "cand_unaware_s1_g01_04.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g01_04::cand_unaware_s1_g01_04(CACHE* cache) : cand_unaware_s1_g01_04(cache, cache->NUM_SET, cache->NUM_WAY) {}

cand_unaware_s1_g01_04::cand_unaware_s1_g01_04(CACHE* cache, long sets_, long ways_)
    : replacement(cache), NUM_SET(sets_), NUM_WAY(ways_),
      rrpv(static_cast<std::size_t>(sets_) * static_cast<std::size_t>(ways_), MAX_RRPV),
      sig(static_cast<std::size_t>(sets_) * static_cast<std::size_t>(ways_), 0),
      shct(SIG_SIZE, 1) // start weakly "not reused" but not maximally dead
{
}

uint32_t cand_unaware_s1_g01_04::compute_sig(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  uint32_t s = static_cast<uint32_t>((v >> 2) ^ (v >> 7) ^ (v >> 13));
  return s & SIG_MASK;
}

long cand_unaware_s1_g01_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  std::size_t base = idx(set, 0);

  // Find current max RRPV position
  auto begin_it = rrpv.begin() + static_cast<long>(base);
  auto end_it = begin_it + NUM_WAY;

  auto max_it = std::max_element(begin_it, end_it);
  uint8_t max_val = *max_it;
  long victim_way = std::distance(begin_it, max_it);

  if (max_val < MAX_RRPV) {
    uint8_t diff = MAX_RRPV - max_val;
    std::transform(begin_it, end_it, begin_it, [diff](uint8_t x) { return static_cast<uint8_t>(x + diff); });
  }

  // Train SHCT using the hardware-maintained "reused" bit of the chosen victim
  uint8_t s = sig[base + static_cast<std::size_t>(victim_way)];
  if (current_set[victim_way].reused) {
    if (shct[s] < 3) {
      ++shct[s];
    }
  } else {
    if (shct[s] > 0) {
      --shct[s];
    }
  }

  return victim_way;
}

void cand_unaware_s1_g01_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit != 0 && way >= 0 && way < NUM_WAY) {
    rrpv[idx(set, way)] = 0;
  }
}

void cand_unaware_s1_g01_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;
  (void)type;

  uint32_t new_sig = compute_sig(ip);
  std::size_t position = idx(set, way);

  sig[position] = static_cast<uint8_t>(new_sig);

  uint8_t counter = shct[new_sig];
  uint8_t insertion_rrpv = static_cast<uint8_t>(MAX_RRPV - counter); // counter in [0,3] -> rrpv in [0,3]

  rrpv[position] = insertion_rrpv;
}
