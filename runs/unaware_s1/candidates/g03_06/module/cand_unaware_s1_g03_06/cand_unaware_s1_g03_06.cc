#include "cand_unaware_s1_g03_06.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g03_06::cand_unaware_s1_g03_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      SHCT(SHCT_SIZE, static_cast<uint8_t>(0))
{
  sample_interval = std::max<long>(1, NUM_SET / static_cast<long>(SAMPLER_SETS));
}

uint8_t& cand_unaware_s1_g03_06::rrpv_at(long set, long way)
{
  return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

long cand_unaware_s1_g03_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  // Age the set so the current maximum RRPV becomes maxRRPV (standard SRRIP/SHIP aging).
  uint8_t max_val = 0;
  for (long w = 0; w < NUM_WAY; ++w)
    max_val = std::max(max_val, rrpv_at(set, w));

  if (auto delta = static_cast<uint8_t>(maxRRPV - max_val); delta != 0)
    for (long w = 0; w < NUM_WAY; ++w)
      rrpv_at(set, w) = static_cast<uint8_t>(rrpv_at(set, w) + delta);

  // Among ways now at maxRRPV, prefer evicting one that has never been reused
  // (never received a demand hit in the LLC while resident). This is a free,
  // ground-truth signal (the `reused` bit) that refines SHIP's PC-based
  // prediction without adding storage.
  long fallback = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (rrpv_at(set, w) == maxRRPV) {
      if (!current_set[w].reused)
        return w;
      if (fallback == -1)
        fallback = w;
    }
  }

  assert(fallback != -1);
  return fallback;
}

void cand_unaware_s1_g03_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)victim_addr;
  (void)type;

  // Train the SHIP sampler only on a small fixed set of sampled sets, to keep
  // storage small and independent of the cache's actual NUM_SET.
  if ((set % sample_interval) == 0) {
    std::size_t s_idx = static_cast<std::size_t>((set / sample_interval) % static_cast<long>(SAMPLER_SETS));
    auto& s_set = sampler[s_idx];

    uint16_t addr_tag = static_cast<uint16_t>(full_addr.to<uint64_t>() & 0xFFFFu);
    uint16_t ip_tag = static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFu);

    auto match_it = std::find_if(s_set.begin(), s_set.end(), [&](const cand_unaware_s1_g03_06_SampleEntry& e) {
      return e.valid && e.addr_tag == addr_tag;
    });

    if (match_it != s_set.end()) {
      // Sampler says this block was seen before: it is reused. Reward its PC.
      auto idx = static_cast<std::size_t>(match_it->ip_tag) % SHCT_PRIME % SHCT_SIZE;
      if (SHCT[idx] > 0)
        SHCT[idx] = static_cast<uint8_t>(SHCT[idx] - 1);

      match_it->used = true;
    } else {
      // Not present: evict the LRU sample slot, possibly penalizing its PC.
      match_it = std::min_element(s_set.begin(), s_set.end(),
                                   [](const cand_unaware_s1_g03_06_SampleEntry& a, const cand_unaware_s1_g03_06_SampleEntry& b) { return a.lru < b.lru; });

      if (match_it->valid && !match_it->used) {
        auto idx = static_cast<std::size_t>(match_it->ip_tag) % SHCT_PRIME % SHCT_SIZE;
        if (SHCT[idx] < SHCT_MAX)
          SHCT[idx] = static_cast<uint8_t>(SHCT[idx] + 1);
      }

      match_it->valid = true;
      match_it->addr_tag = addr_tag;
      match_it->ip_tag = ip_tag;
      match_it->used = false;
    }

    // Update LRU stamps within this sample set.
    for (auto& e : s_set)
      if (e.lru > 0)
        e.lru = static_cast<uint8_t>(e.lru - 1);
    match_it->lru = static_cast<uint8_t>(SAMPLER_WAYS - 1);
  }

  if (hit != 0 && way >= 0 && way < NUM_WAY)
    rrpv_at(set, way) = 0;
}

void cand_unaware_s1_g03_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)victim_addr;
  (void)full_addr;

  if (type == access_type::WRITE) {
    rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV - 1);
    return;
  }

  uint16_t ip_tag = static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFu);
  auto idx = static_cast<std::size_t>(ip_tag) % SHCT_PRIME % SHCT_SIZE;

  rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV - 1);
  if (SHCT[idx] >= SHCT_MAX)
    rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV);
}

void cand_unaware_s1_g03_06::replacement_final_stats() {}
