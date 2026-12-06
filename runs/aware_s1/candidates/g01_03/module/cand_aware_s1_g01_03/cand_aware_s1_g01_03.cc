#include "cand_aware_s1_g01_03.h"

#include <algorithm>
#include <cassert>

cand_aware_s1_g01_03::cand_aware_s1_g01_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      sig_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      view(cache)
{
  // SHCT default-initialised (fwcounter starts at 0 => "unknown/dead" prediction)
}

long cand_aware_s1_g01_03::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
                                   champsim::address /*ip*/, champsim::address /*full_addr*/, access_type /*type*/)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it = static_cast<uint8_t>(*it + rrpv_update);

  assert(begin <= victim);
  assert(victim < end);

  long victim_way = std::distance(begin, victim);

  // Bounded cross-level reprieve check: if the chosen victim is still resident
  // and actively re-referenced above us, it is likely alive even though the
  // LLC-local RRPV/SHiP state marks it dead. Give it one reprieve and pick the
  // next-oldest candidate instead. At most 2 upper-level queries here.
  const auto& cand = current_set[victim_way];
  if (cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
    *victim = static_cast<uint8_t>(maxRRPV - 1); // protect this block for now

    auto victim2 = std::max_element(begin, end);
    victim_way = std::distance(begin, victim2);
  }

  // Train the reuse predictor using the block that is actually about to be evicted.
  auto final_idx = idx(set, victim_way);
  uint8_t sig = sig_values[final_idx];
  if (current_set[victim_way].reused) {
    SHCT[sig] += 1;
  } else {
    SHCT[sig] -= 1;
  }

  return victim_way;
}

void cand_aware_s1_g01_03::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (hit)
    rrpv_values[idx(set, way)] = 0;
}

void cand_aware_s1_g01_03::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address ip,
                                              champsim::address /*victim_addr*/, access_type type)
{
  auto id = idx(set, way);

  // writebacks carry no useful PC; insert mid-way without touching the predictor.
  if (type == access_type::WRITE) {
    rrpv_values[id] = static_cast<uint8_t>(maxRRPV - 1);
    return;
  }

  uint8_t sig = compute_sig(ip);
  sig_values[id] = sig;

  // Predict: a signature with a low (min) counter has shown no reuse history,
  // so insert it near-dead; otherwise protect it a bit more.
  if (SHCT[sig].is_min())
    rrpv_values[id] = static_cast<uint8_t>(maxRRPV);
  else
    rrpv_values[id] = static_cast<uint8_t>(maxRRPV - 1);
}
