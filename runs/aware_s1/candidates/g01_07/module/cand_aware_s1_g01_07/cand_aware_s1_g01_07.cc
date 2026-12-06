#include "cand_aware_s1_g01_07.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_aware_s1_g01_07::cand_aware_s1_g01_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      sig_table(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0})
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int cand_aware_s1_g01_07::get_rrpv(long set, long way) const
{
  return rrpv_values[static_cast<std::size_t>(set * NUM_WAY + way)];
}

void cand_aware_s1_g01_07::set_rrpv(long set, long way, int value)
{
  if (value < 0)
    value = 0;
  if (value > maxRRPV)
    value = maxRRPV;
  rrpv_values[static_cast<std::size_t>(set * NUM_WAY + way)] = static_cast<uint8_t>(value);
}

std::size_t cand_aware_s1_g01_07::signature_of(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13) ^ (v >> 19);
  return static_cast<std::size_t>(h & SIG_MASK);
}

void cand_aware_s1_g01_07::train_shct(uint32_t cpu, long set, long way, bool reused)
{
  auto idx = static_cast<std::size_t>(sig_table[static_cast<std::size_t>(set * NUM_WAY + way)]) & SIG_MASK;
  auto cpu_idx = (cpu < SHCT.size()) ? cpu : 0u;
  if (reused)
    SHCT[cpu_idx][idx] -= 1; // reused while resident -> looks more "live"
  else
    SHCT[cpu_idx][idx] += 1; // evicted without a hit -> looks more "dead"
}

long cand_aware_s1_g01_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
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

  // Step 2: pick a victim among maxRRPV ways, skipping blocks that are still
  // resident and actively re-referenced in the L2/L1 (round 0 only). If none
  // qualify, give protected lines one grace cycle and retry unconditionally.
  for (int round = 0; round < 2; ++round) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (get_rrpv(set, w) == maxRRPV) {
        bool protect = false;
        if (round == 0) {
          auto addr = current_set[w].address;
          if (view.upper_resident(addr) && view.upper_rereferenced(addr))
            protect = true;
        }
        if (!protect) {
          train_shct(triggering_cpu, set, w, current_set[w].reused);
          return w;
        }
      }
    }
    // No acceptable candidate in round 0: demote the protected max-RRPV ways
    // by one grace step and age everything else towards maxRRPV, then retry.
    for (long w = 0; w < NUM_WAY; ++w) {
      int r = get_rrpv(set, w);
      if (r == maxRRPV)
        set_rrpv(set, w, maxRRPV - 1);
      else if (r < maxRRPV)
        set_rrpv(set, w, r + 1);
    }
  }

  // Fallback (rare: entire set protected and already at max twice in a row).
  train_shct(triggering_cpu, set, 0, current_set[0].reused);
  return 0;
}

void cand_aware_s1_g01_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

void cand_aware_s1_g01_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);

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
