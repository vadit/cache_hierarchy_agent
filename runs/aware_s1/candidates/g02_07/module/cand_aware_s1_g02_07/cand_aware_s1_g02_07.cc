#include "cand_aware_s1_g02_07.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g02_07::cand_aware_s1_g02_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      SAMPLE_SETS(std::max<long>(1, NUM_SET / SAMPLE_RATE)),
      sampler(static_cast<std::size_t>(SAMPLE_SETS * NUM_WAY) * NUM_CPUS),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieved_flags(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g02_07::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g02_07::get_reprieved(long set, long way) { return reprieved_flags.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g02_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  assert(begin <= victim);
  assert(victim < end);
  long victim_way = std::distance(begin, victim);

  // Cross-level protection: an LLC-dead-looking block may still be hammered by the
  // L2/L1, which never shows up as an LLC hit. Evicting it causes a back-invalidation
  // that costs an upper-level miss on the very next access. Check (bounded to at most
  // two upper-level queries) whether the chosen candidate is currently resident and
  // being re-referenced upstream; if so, give it a reprieve and pick the next-best
  // candidate instead. To avoid indefinitely protecting lines in streaming patterns
  // that look locally "active" at the L2 but never hit in the LLC, each resident block
  // may receive at most one such reprieve during its lifetime in the cache.
  const auto& cand = current_set[victim_way];
  uint8_t& already_reprieved = get_reprieved(set, victim_way);
  if (!already_reprieved && cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
    *victim = maxRRPV - 1;
    already_reprieved = 1;
    auto victim2 = std::max_element(begin, end);
    if (*victim2 == maxRRPV)
      victim_way = std::distance(begin, victim2);
    // otherwise no other candidate is at maxRRPV; fall back to the demoted original
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g02_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // only sample every SAMPLE_RATE-th set to keep the sampler small
  if (SAMPLE_SETS > 0 && (set % SAMPLE_RATE) == 0) {
    auto s_idx = set / SAMPLE_RATE;
    auto s_set_begin = std::next(std::begin(sampler), (s_idx + SAMPLE_SETS * static_cast<long>(triggering_cpu)) * NUM_WAY);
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

void cand_aware_s1_g02_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // new block starts with a fresh chance at an upper-level reprieve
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
