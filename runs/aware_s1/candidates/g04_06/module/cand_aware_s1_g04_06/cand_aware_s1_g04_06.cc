#include "cand_aware_s1_g04_06.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g04_06::cand_aware_s1_g04_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_count(static_cast<std::size_t>(NUM_SET * NUM_WAY), MAX_REPRIEVES),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g04_06::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g04_06::get_reprieve(long set, long way) { return reprieve_count.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g04_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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
  // that costs an upper-level miss on the very next access. We grant this reprieve
  // only if (a) the block was not already predicted dead-on-arrival by SHiP at fill
  // time, and (b) it still has reprieve budget left. Each grant consumes one unit of
  // budget, so a given fill can be rescued at most MAX_REPRIEVES times before being
  // forced out, bounding how long a streaming/strided line (e.g. roms_s) can delay
  // eviction while still letting genuinely hot multi-pass lines (mcf_s, omnetpp, wrf)
  // survive more than a single rescue.
  const auto& cand = current_set[victim_way];
  bool eligible = get_reprieve(set, victim_way) > 0;
  if (cand.valid && eligible && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
    get_reprieve(set, victim_way) -= 1; // consume one reprieve unit
    *victim = maxRRPV - 1;
    auto victim2 = std::max_element(begin, end);
    if (*victim2 == maxRRPV)
      victim_way = std::distance(begin, victim2);
    // otherwise no other candidate is at maxRRPV; fall back to the demoted original
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g04_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // update sampler
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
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

void cand_aware_s1_g04_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_reprieve(set, way) = MAX_REPRIEVES;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
  bool dead_predicted = SHCT[triggering_cpu][SHCT_idx].is_max();

  get_rrpv(set, way) = dead_predicted ? maxRRPV : maxRRPV - 1;
  // Lines predicted dead-on-arrival by SHiP get zero reprieve budget and can
  // never be rescued by the upstream-activity check. Lines SHiP believes may
  // still be reused start with a budget of MAX_REPRIEVES, allowing multiple
  // rescues across successive eviction sweeps for genuinely multi-pass-hot
  // upstream lines, while still bounding worst-case protection length.
  get_reprieve(set, way) = dead_predicted ? 0 : MAX_REPRIEVES;
}
