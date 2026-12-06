#include "cand_aware_s1_g02_06.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_aware_s1_g02_06::cand_aware_s1_g02_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      sig_table(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      reprieve_used(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0})
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int cand_aware_s1_g02_06::get_rrpv(long set, long way) const
{
  return rrpv_values[static_cast<std::size_t>(set * NUM_WAY + way)];
}

void cand_aware_s1_g02_06::set_rrpv(long set, long way, int value)
{
  if (value < 0)
    value = 0;
  if (value > maxRRPV)
    value = maxRRPV;
  rrpv_values[static_cast<std::size_t>(set * NUM_WAY + way)] = static_cast<uint8_t>(value);
}

std::size_t cand_aware_s1_g02_06::signature_of(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13) ^ (v >> 19);
  return static_cast<std::size_t>(h & SIG_MASK);
}

void cand_aware_s1_g02_06::train_shct(uint32_t cpu, long set, long way, bool reused)
{
  auto idx = static_cast<std::size_t>(sig_table[static_cast<std::size_t>(set * NUM_WAY + way)]) & SIG_MASK;
  auto cpu_idx = (cpu < SHCT.size()) ? cpu : 0u;
  if (reused)
    SHCT[cpu_idx][idx] -= 1; // reused while resident -> looks more "live"
  else
    SHCT[cpu_idx][idx] += 1; // evicted without a hit -> looks more "dead"
}

long cand_aware_s1_g02_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  // Step 1: align so the current maximum RRPV in the set equals maxRRPV.
  int cur_max = 0;
  for (long w = 0; w < NUM_WAY; ++w)
    cur_max = std::max(cur_max, get_rrpv(set, w));
  int delta = maxRRPV - cur_max;
  if (delta != 0) {
    for (long w = 0; w < NUM_WAY; ++w)
      set_rrpv(set, w, get_rrpv(set, w) + delta);
  }

  // Step 2: find the first maxRRPV candidate.
  long victim_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (get_rrpv(set, w) == maxRRPV) {
      victim_way = w;
      break;
    }
  }
  if (victim_way < 0)
    victim_way = 0; // should not normally happen after alignment

  // Step 3: cross-level reprieve check (bounded to 2 upper-level queries),
  // but only once per line's residency (reprieve_used flag) to avoid
  // repeatedly protecting streaming/false-positive "active" lines.
  auto idx0 = static_cast<std::size_t>(set * NUM_WAY + victim_way);
  auto addr0 = current_set[victim_way].address;

  if (!reprieve_used[idx0] && view.upper_resident(addr0) && view.upper_rereferenced(addr0)) {
    reprieve_used[idx0] = 1;
    set_rrpv(set, victim_way, maxRRPV - 1);

    long alt_way = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (get_rrpv(set, w) == maxRRPV) {
        alt_way = w;
        break;
      }
    }
    if (alt_way >= 0)
      victim_way = alt_way;
    // else: no alternative candidate; fall back to the demoted original
    // (whole set must already be protected or at lower RRPV).
  }

  train_shct(triggering_cpu, set, victim_way, current_set[victim_way].reused);
  return victim_way;
}

void cand_aware_s1_g02_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit) {
    auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
    set_rrpv(set, way, 0);
    reprieve_used[idx] = 0; // fresh LLC hit: clear reprieve budget
  }
}

void cand_aware_s1_g02_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
  reprieve_used[idx] = 0; // new residency: reset the one-time reprieve budget

  if (type == access_type::WRITE) {
    // Writeback fill from L2: no useful PC signature, insert at a moderately
    // distant RRPV without touching the predictor.
    sig_table[idx] = 0;
    set_rrpv(set, way, maxRRPV - 1);
    return;
  }

  auto sig = signature_of(ip);
  sig_table[idx] = static_cast<uint8_t>(sig);

  auto cpu_idx = (triggering_cpu < SHCT.size()) ? triggering_cpu : 0u;
  if (SHCT[cpu_idx][sig].is_max())
    set_rrpv(set, way, maxRRPV);     // predicted dead-on-arrival: evict soon
  else
    set_rrpv(set, way, maxRRPV - 1); // predicted potentially useful
}
