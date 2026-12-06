#include "cand_aware_s1_g07_06.h"

#include <algorithm>
#include <cassert>
#include <iterator>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g07_06::cand_aware_s1_g07_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_budget(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  SHCT.resize(NUM_CPUS);
}

int& cand_aware_s1_g07_06::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g07_06::get_reprieve_budget(long set, long way) { return reprieve_budget.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t cand_aware_s1_g07_06::tier_cap(uint8_t shct_val)
{
  // Map the 3-bit SHCT confidence (0 = reliably reused, 7 = reliably dies
  // without reuse) onto a 0..3 reprieve budget. PCs predicted dead get no
  // cross-level protection at all (budget 0: find_victim will not even issue
  // the upper-level query), while PCs predicted live get full protection.
  if (shct_val >= 6) return 0;
  if (shct_val >= 4) return 1;
  if (shct_val >= 2) return 2;
  return 3;
}

// find replacement victim
long cand_aware_s1_g07_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  // Cross-level protection, gated by the PC-confidence-derived reprieve
  // budget of this specific resident block. A block whose filling/hitting
  // PC was known to reliably die without reuse has budget 0 and is evicted
  // immediately with no upper-level query at all (saving query traffic on
  // streaming workloads); a block from a historically-reused PC gets up to
  // 3 chances to be spared if the upper levels show it is still hot.
  auto& budget = get_reprieve_budget(set, victim_way);
  if (budget > 0) {
    const auto& cand = current_set[victim_way];
    if (cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
      *victim = maxRRPV - 1;
      auto victim2 = std::max_element(begin, end);
      if (*victim2 == maxRRPV) {
        budget -= 1; // consume one unit of reprieve budget
        victim_way = std::distance(begin, victim2);
      }
      // otherwise no other candidate is at maxRRPV; fall back to the demoted
      // original (nothing else can be chosen, so the query bought no real
      // protection here, but we still do not charge the budget).
    }
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g07_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // update sampler / SHCT training
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    auto match = std::find_if(s_set_begin, s_set_end, [addr = full_addr, shamt = sampler_tag_bits](auto x) {
      return x.valid && x.address.slice_upper(shamt) == addr.slice_upper(shamt);
    });
    if (match != s_set_end) {
      auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx].dec();

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx].inc();
      }

      match->valid = true;
      match->address = full_addr;
      match->ip = ip;
      match->used = false;
    }

    match->last_used = access_count++;
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    // A genuine LLC demand hit refreshes the reprieve budget to the PC's
    // *current* confidence level, rather than to a fixed constant: if the
    // PC has since proven itself reused, the block regains full protection;
    // if the PC is still mostly predicted dead and this hit was incidental,
    // only a small budget is restored.
    auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
    get_reprieve_budget(set, way) = tier_cap(SHCT[triggering_cpu][SHCT_idx].value());
  }
}

void cand_aware_s1_g07_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  using namespace champsim::data::data_literals;

  // handle writeback access: no upper-level copy remains for this block, so
  // cross-level reprieve would be pointless.
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_reprieve_budget(set, way) = 0;
    return;
  }

  // SHIP-confidence-derived insertion RRPV and reprieve budget
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
  uint8_t cap = tier_cap(SHCT[triggering_cpu][SHCT_idx].value());

  get_reprieve_budget(set, way) = cap;
  get_rrpv(set, way) = (cap == 0) ? maxRRPV : (maxRRPV - 1);
}
