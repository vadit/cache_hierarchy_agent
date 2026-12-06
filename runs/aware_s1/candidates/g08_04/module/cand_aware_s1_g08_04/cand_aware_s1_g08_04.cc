#include "cand_aware_s1_g08_04.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g08_04::cand_aware_s1_g08_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_trust(static_cast<std::size_t>(NUM_SET), TRUST_INIT),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g08_04::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g08_04::get_reprieve_cnt(long set, long way) { return reprieve_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g08_04::get_trust(long set) { return set_trust.at(static_cast<std::size_t>(set)); }

uint8_t cand_aware_s1_g08_04::get_effective_cap(long set) const
{
  uint8_t trust = set_trust.at(static_cast<std::size_t>(set));
  if (trust < TRUST_LOW_THRESH)
    return 1;
  if (trust < TRUST_HIGH_THRESH)
    return 2;
  return MAX_REPRIEVE; // 3
}

// find replacement victim
long cand_aware_s1_g08_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  // Per-set adaptive reprieve cap: learned from outcome feedback (see
  // update_replacement_state and the end of this function) rather than a
  // fixed constant. Sets where reprieves tend to be wasted shrink toward a
  // cap of 1; sets where reprieves reliably lead to later hits grow toward
  // a cap of MAX_REPRIEVE.
  uint8_t cap = get_effective_cap(set);

  auto& cnt = get_reprieve_cnt(set, victim_way);
  if (cnt < cap) {
    const auto& cand = current_set[victim_way];
    if (cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
      *victim = maxRRPV - 1;
      auto victim2 = std::max_element(begin, end);
      if (*victim2 == maxRRPV) {
        cnt = static_cast<uint8_t>(cnt + 1); // consume one unit of reprieve budget
        victim_way = std::distance(begin, victim2);
      }
      // otherwise no other candidate is at maxRRPV; fall back to the demoted original
    }
  }

  // Outcome-feedback: whichever block is actually evicted now, check
  // whether it still carries an un-consumed reprieve credit (reprieve_cnt >
  // 0). If so, that past reprieve never translated into a later LLC hit
  // (hits reset the counter to 0) and is therefore judged "wasted" for this
  // set, nudging the set's trust counter down so future reprieve budgets on
  // this set shrink. Successful reprieves are rewarded symmetrically in
  // update_replacement_state on the hit path.
  if (get_reprieve_cnt(set, victim_way) > 0) {
    auto& trust = get_trust(set);
    if (trust > 0)
      trust -= 1;
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g08_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

  if (hit) {
    get_rrpv(set, way) = 0;

    // Outcome-feedback (success side): if this hitting block had been
    // reprieved at least once since its last fill/hit (reprieve_cnt > 0),
    // the reprieve clearly paid off, so reward this set's trust counter so
    // future reprieve budgets on this set can grow back toward the max.
    auto& cnt = get_reprieve_cnt(set, way);
    if (cnt > 0) {
      auto& trust = get_trust(set);
      if (trust < TRUST_MAX)
        trust += 1;
    }
    cnt = 0;
  }
}

void cand_aware_s1_g08_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // a fresh block starts with a full reprieve budget
  get_reprieve_cnt(set, way) = 0;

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
