#include "cand_aware_s1_g04_00.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g04_00::cand_aware_s1_g04_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sample_rate(std::max<long>(1, NUM_SET / SAMPLE_SETS)),
      sampler(static_cast<std::size_t>(SAMPLE_SETS) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieved(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      sampler_tag_bits(cache->OFFSET_BITS), view(cache)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g04_00::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_aware_s1_g04_00::get_reprieved(long set, long way) { return reprieved.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g04_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  long victim_way = std::distance(begin, victim);

  // Cross-level protection: the chosen LLC victim may still be hot in the
  // upper levels (L2/L1) even though it has had no reuse here. Evicting it
  // would trigger an inclusion back-invalidation that hurts performance.
  // We spend at most 1 query per eviction, and only if this exact block
  // has not already been reprieved once during its current residency
  // (blocking repeated rescues of the same line on successive eviction
  // sweeps, which would otherwise happen forever under a non-terminating
  // L2 streaming/strided access pattern).
  if (!get_reprieved(set, victim_way)) {
    champsim::address cand_addr = current_set[victim_way].address;
    if (view.upper_resident(cand_addr) && view.upper_rereferenced(cand_addr)) {
      *victim = 0; // spare it, like a demand hit
      get_reprieved(set, victim_way) = 1;
      auto victim2 = std::max_element(begin, end);
      victim = victim2;
      victim_way = std::distance(begin, victim2);
    }
  }

  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  assert(begin <= victim);
  assert(victim < end);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g04_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // update sampler: only sample one set out of every `sample_rate` sets
  if ((set % sample_rate) == 0) {
    auto s_idx = set / sample_rate;
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + SAMPLE_SETS * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    // check hit
    auto match = std::find_if(s_set_begin, s_set_end, [addr = full_addr, shamt = sampler_tag_bits](auto x) {
      return x.valid && x.address.slice_upper(shamt) == addr.slice_upper(shamt);
    });
    if (match != s_set_end) {
      auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->address = full_addr;
      match->ip = ip;
      match->used = false;
    }

    // update LRU state
    match->last_used = access_count++;
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_aware_s1_g04_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // a new block occupies this way: it has not been reprieved yet during
  // this residency.
  get_reprieved(set, way) = 0;

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
