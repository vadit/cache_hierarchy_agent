#include "cand_aware_s1_g02_02.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_aware_s1_g02_02::cand_aware_s1_g02_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      sig_table(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      reprieve_used(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0})
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

std::size_t cand_aware_s1_g02_02::idx(long set, long way) const
{
  return static_cast<std::size_t>(set * NUM_WAY + way);
}

int cand_aware_s1_g02_02::get_rrpv(long set, long way) const
{
  return rrpv_values[idx(set, way)];
}

void cand_aware_s1_g02_02::set_rrpv(long set, long way, int value)
{
  if (value < 0)
    value = 0;
  if (value > maxRRPV)
    value = maxRRPV;
  rrpv_values[idx(set, way)] = static_cast<uint8_t>(value);
}

std::size_t cand_aware_s1_g02_02::signature_of(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13) ^ (v >> 19);
  return static_cast<std::size_t>(h & SIG_MASK);
}

void cand_aware_s1_g02_02::train_shct(uint32_t cpu, long set, long way, bool reused)
{
  auto sig = static_cast<std::size_t>(sig_table[idx(set, way)]) & SIG_MASK;
  auto cpu_idx = (cpu < SHCT.size()) ? cpu : 0u;
  if (reused)
    SHCT[cpu_idx][sig] -= 1; // reused while resident -> looks more "live"
  else
    SHCT[cpu_idx][sig] += 1; // evicted without a hit -> looks more "dead"
}

long cand_aware_s1_g02_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  // Align the set so the current maximum RRPV equals maxRRPV.
  int cur_max = 0;
  for (long w = 0; w < NUM_WAY; ++w)
    cur_max = std::max(cur_max, get_rrpv(set, w));
  int delta = maxRRPV - cur_max;
  if (delta != 0) {
    for (long w = 0; w < NUM_WAY; ++w)
      set_rrpv(set, w, get_rrpv(set, w) + delta);
  }

  // Pick the first candidate at maxRRPV (standard SRRIP victim selection).
  long cand = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (get_rrpv(set, w) == maxRRPV) {
      cand = w;
      break;
    }
  }
  if (cand < 0)
    cand = 0; // should not happen after alignment, but stay safe

  // Bounded cross-level check (at most two upper-level queries): if this
  // candidate is still resident and actively re-referenced in the L2/L1, and
  // it has not already consumed its one-time reprieve, give it a single
  // grace cycle and look for an already-present alternative max-RRPV way.
  if (!reprieve_used[idx(set, cand)]) {
    auto addr = current_set[cand].address;
    if (view.upper_resident(addr) && view.upper_rereferenced(addr)) {
      reprieve_used[idx(set, cand)] = 1;
      set_rrpv(set, cand, maxRRPV - 1);

      long alt = -1;
      for (long w = 0; w < NUM_WAY; ++w) {
        if (w != cand && get_rrpv(set, w) == maxRRPV) {
          alt = w;
          break;
        }
      }
      if (alt >= 0) {
        train_shct(triggering_cpu, set, alt, current_set[alt].reused);
        return alt;
      }
      // No alternative candidate exists: evict the (now demoted) original anyway.
    }
  }

  train_shct(triggering_cpu, set, cand, current_set[cand].reused);
  return cand;
}

void cand_aware_s1_g02_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit)
    set_rrpv(set, way, 0);
}

void cand_aware_s1_g02_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  auto i = idx(set, way);
  reprieve_used[i] = 0; // fresh line: reset the one-time grace allowance

  if (type == access_type::WRITE) {
    // Writeback fill from L2: no useful PC signature, insert at a moderately
    // distant RRPV without touching the predictor.
    sig_table[i] = 0;
    set_rrpv(set, way, maxRRPV - 1);
    return;
  }

  auto sig = signature_of(ip);
  sig_table[i] = static_cast<uint8_t>(sig);

  auto cpu_idx = (triggering_cpu < SHCT.size()) ? triggering_cpu : 0u;
  if (SHCT[cpu_idx][sig].is_max())
    set_rrpv(set, way, maxRRPV);     // predicted dead-on-arrival: evict soon
  else
    set_rrpv(set, way, maxRRPV - 1); // predicted potentially useful
}
