#include "cand_unaware_s1_g07_04.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_unaware_s1_g07_04::cand_unaware_s1_g07_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      hot_bit(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(0))
{
}

int cand_unaware_s1_g07_04::get_rrpv(long set, long way) const
{
  return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

void cand_unaware_s1_g07_04::set_rrpv(long set, long way, int value)
{
  rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)) = static_cast<uint8_t>(value);
}

bool cand_unaware_s1_g07_04::get_hot(long set, long way) const
{
  return hot_bit.at(static_cast<std::size_t>(set * NUM_WAY + way)) != 0;
}

void cand_unaware_s1_g07_04::set_hot(long set, long way, bool value)
{
  hot_bit.at(static_cast<std::size_t>(set * NUM_WAY + way)) = static_cast<uint8_t>(value ? 1 : 0);
}

std::size_t cand_unaware_s1_g07_04::sampler_index(champsim::address full_addr)
{
  uint64_t a = full_addr.to<uint64_t>();
  uint64_t h = a ^ (a >> 16);
  return static_cast<std::size_t>(h % SAMPLER_SIZE);
}

uint16_t cand_unaware_s1_g07_04::sampler_tag(champsim::address full_addr)
{
  uint64_t a = full_addr.to<uint64_t>();
  return static_cast<uint16_t>((a >> 6) & 0xFFFFu);
}

std::size_t cand_unaware_s1_g07_04::shct_index(champsim::address ip)
{
  uint64_t p = ip.to<uint64_t>();
  uint64_t h = p ^ (p >> 7) ^ (p >> 13);
  return static_cast<std::size_t>(h % SHCT_SIZE);
}

// find replacement victim
long cand_unaware_s1_g07_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                   champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  // SRRIP aging: bring the current max RRPV in this set up to maxRRPV,
  // preserving relative order of all other ways.
  int cur_max = 0;
  for (long way = 0; way < NUM_WAY; ++way)
    cur_max = std::max(cur_max, get_rrpv(set, way));

  int rrpv_update = maxRRPV - cur_max;
  if (rrpv_update != 0) {
    for (long way = 0; way < NUM_WAY; ++way)
      set_rrpv(set, way, get_rrpv(set, way) + rrpv_update);
  }

  // Victim selection among ways at maxRRPV, in three tiers:
  //  1) not reused & not hot  -> weak signature, no reuse evidence: true dead, evict first
  //  2) not reused & hot      -> strong live prediction but unconfirmed: give one more chance
  //  3) reused                -> confirmed live: evict only as last resort
  long fallback = -1;
  long tier2 = -1;

  for (long way = 0; way < NUM_WAY; ++way) {
    if (get_rrpv(set, way) == maxRRPV) {
      if (fallback < 0)
        fallback = way;

      bool is_reused = current_set[way].reused;
      bool is_hot = get_hot(set, way);

      if (!is_reused && !is_hot)
        return way; // tier 1: best candidate, return immediately
      if (!is_reused && is_hot && tier2 < 0)
        tier2 = way; // tier 2: remember but keep looking for tier 1
    }
  }

  if (tier2 >= 0)
    return tier2;

  assert(fallback >= 0);
  return fallback;
}

// called on every cache hit and on every miss lookup (way == NUM_WAY on miss; use only for training)
void cand_unaware_s1_g07_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit) {
    // reward the sampler entry (if any) tracking this address: reuse observed
    auto idx = sampler_index(full_addr);
    auto tag = sampler_tag(full_addr);
    auto& entry = sampler[idx];
    if (entry.valid && entry.tag == tag) {
      entry.used = true;
      if (SHCT[entry.shct_idx] > 0)
        SHCT[entry.shct_idx] -= 1;
    }

    set_rrpv(set, way, 0);
  }
}

void cand_unaware_s1_g07_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)victim_addr;

  // handle writeback fills (no PC information, no training)
  if (access_type{type} == access_type::WRITE) {
    set_rrpv(set, way, maxRRPV - 1);
    set_hot(set, way, false);
    return;
  }

  auto sidx = shct_index(ip);

  // train SHCT from sampler eviction before installing the new entry
  auto s_idx = sampler_index(full_addr);
  auto tag = sampler_tag(full_addr);
  auto& entry = sampler[s_idx];
  if (entry.valid && entry.tag != tag && !entry.used) {
    // the previous sampled fill at this slot was never reused: penalize its signature
    if (SHCT[entry.shct_idx] < SHCT_MAX)
      SHCT[entry.shct_idx] += 1;
  }

  entry.valid = true;
  entry.used = false;
  entry.tag = tag;
  entry.shct_idx = static_cast<uint16_t>(sidx);

  // SHiP-based insertion
  unsigned shct_val = SHCT[sidx];
  int insert_rrpv = (shct_val >= SHCT_MAX) ? maxRRPV : (maxRRPV - 1);
  set_rrpv(set, way, insert_rrpv);
  set_hot(set, way, shct_val < HOT_THRESHOLD);
}
