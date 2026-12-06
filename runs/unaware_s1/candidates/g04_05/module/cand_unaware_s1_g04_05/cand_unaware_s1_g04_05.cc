#include "cand_unaware_s1_g04_05.h"

#include <algorithm>
#include <cassert>
#include <iterator>

#include "champsim.h"

cand_unaware_s1_g04_05::cand_unaware_s1_g04_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sample_rate(std::max<long>(1, NUM_SET / NUM_SAMPLE_SETS)),
      sampler(static_cast<std::size_t>(NUM_SAMPLE_SETS * NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      recent_reuse(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

uint8_t& cand_unaware_s1_g04_05::rrpv_at(long set, long way) { return rrpv_values[static_cast<std::size_t>(set * NUM_WAY + way)]; }

uint8_t& cand_unaware_s1_g04_05::recent_reuse_at(long set, long way) { return recent_reuse[static_cast<std::size_t>(set * NUM_WAY + way)]; }

long cand_unaware_s1_g04_05::sample_index(long set) const
{
  if (sample_rate <= 0 || (set % sample_rate) != 0)
    return -1;
  long idx = set / sample_rate;
  if (idx >= NUM_SAMPLE_SETS)
    return -1;
  return idx;
}

// find replacement victim
long cand_unaware_s1_g04_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)current_set;
  (void)ip;
  (void)full_addr;
  (void)type;

  int max_val = 0;
  for (long w = 0; w < NUM_WAY; ++w)
    max_val = std::max<int>(max_val, rrpv_at(set, w));

  // Among ways currently at the maximum RRPV, prefer to evict one that has
  // not scored a demand hit *recently*, as tracked by our own software
  // recent_reuse flag (set on hits, continuously decayed by a slow sweep in
  // update_replacement_state). This avoids the stale, ever-sticky signal of
  // a hardware reuse bit that never resets.
  long victim_way = -1;
  long fallback_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (rrpv_at(set, w) == max_val) {
      if (fallback_way < 0)
        fallback_way = w;
      if (recent_reuse_at(set, w) == 0) {
        victim_way = w;
        break;
      }
    }
  }
  if (victim_way < 0)
    victim_way = fallback_way;

  // SRRIP aging: shift the whole set so the current max reaches maxRRPV
  int rrpv_update = maxRRPV - max_val;
  if (rrpv_update != 0)
    for (long w = 0; w < NUM_WAY; ++w)
      rrpv_at(set, w) = static_cast<uint8_t>(rrpv_at(set, w) + rrpv_update);

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g04_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;

  // SHIP-style sampler training, restricted to a small fixed subset of sets
  long s_idx = sample_index(set);
  if (s_idx >= 0 && type != access_type::WRITE) {
    auto s_begin = std::next(std::begin(sampler), s_idx * NUM_WAY);
    auto s_end = std::next(s_begin, NUM_WAY);

    auto addr_tag = static_cast<uint32_t>(full_addr.to<uint64_t>() & 0xFFFFFFFFULL);
    auto ip_tag = static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFULL);

    auto match = std::find_if(s_begin, s_end, [&](const auto& e) { return e.valid && e.addr_tag == addr_tag; });

    if (match != s_end) {
      auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;
      match->used = true;
    } else {
      match = std::min_element(s_begin, s_end, [](const auto& a, const auto& b) { return a.last_used < b.last_used; });

      if (match->valid && !match->used) {
        auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->addr_tag = addr_tag;
      match->ip_tag = ip_tag;
      match->used = false;
    }

    match->last_used = access_count++;
  }

  if (hit) {
    rrpv_at(set, way) = 0;
    recent_reuse_at(set, way) = 1;
  }

  // Slow, continuously-cycling decay sweep: every LLC access (hit or miss)
  // clears the recent_reuse bits of exactly one set, so a full sweep over
  // all sets takes NUM_SET accesses, bounding how long a stale "recently
  // reused" signal can persist without any extra per-set bookkeeping.
  for (long w = 0; w < NUM_WAY; ++w)
    recent_reuse[static_cast<std::size_t>(decay_ptr * NUM_WAY + w)] = 0;
  decay_ptr = (decay_ptr + 1) % NUM_SET;
}

void cand_unaware_s1_g04_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // new block starts with no recent reuse
  recent_reuse_at(set, way) = 0;

  // handle writeback access
  if (type == access_type::WRITE) {
    rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV - 1);
    return;
  }

  // SHIP prediction
  auto ip_tag = static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFULL);
  auto SHCT_idx = static_cast<std::size_t>(ip_tag) % SHCT_PRIME;

  rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV - 1);
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    rrpv_at(set, way) = static_cast<uint8_t>(maxRRPV);
}
