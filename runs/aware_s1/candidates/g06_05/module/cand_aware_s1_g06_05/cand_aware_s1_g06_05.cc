#include "cand_aware_s1_g06_05.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g06_05::cand_aware_s1_g06_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_stream_score(static_cast<std::size_t>(NUM_SET), uint8_t{16}),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g06_05::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g06_05::get_reprieve_cnt(long set, long way) { return reprieve_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g06_05::get_set_score(long set) { return set_stream_score.at(static_cast<std::size_t>(set)); }

int cand_aware_s1_g06_05::reprieve_cap_for_set(long set) const
{
  uint8_t s = set_stream_score[static_cast<std::size_t>(set)];
  if (s >= 24)
    return 1; // mostly-wasted reprieves here -> likely streaming set, be stingy
  if (s <= 8)
    return 3; // mostly-productive reprieves here -> likely genuinely-reused set, be generous
  return 2;
}

void cand_aware_s1_g06_05::bump_score(long set, int delta)
{
  int ns = static_cast<int>(set_stream_score[static_cast<std::size_t>(set)]) + delta;
  if (ns < 0)
    ns = 0;
  if (ns > 31)
    ns = 31;
  set_stream_score[static_cast<std::size_t>(set)] = static_cast<uint8_t>(ns);
}

// find replacement victim
long cand_aware_s1_g06_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  // Cross-level protection with a per-set adaptive reprieve cap: an
  // LLC-dead-looking block may still be hammered by the L2/L1, which never
  // shows up as an LLC hit. Evicting it causes a back-invalidation that costs
  // an upper-level miss on the very next access. We query upper-level
  // residency/reuse only while this line still has reprieve budget left
  // under the set's current cap; the cap itself adapts based on whether past
  // reprieves in this set actually paid off (see update below), bounding
  // false protection and extra query traffic on streaming sets while
  // tolerating several reprieves on sets with genuine upstream reuse.
  int cap = reprieve_cap_for_set(set);
  auto& cnt = get_reprieve_cnt(set, victim_way);
  if (cnt < cap) {
    const auto& cand = current_set[victim_way];
    if (cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
      *victim = maxRRPV - 1;
      auto victim2 = std::max_element(begin, end);
      if (*victim2 == maxRRPV) {
        cnt = static_cast<uint8_t>(std::min<int>(cnt + 1, MAX_REPRIEVE_HARD)); // consume one unit of reprieve budget
        victim_way = std::distance(begin, victim2);
      }
      // otherwise no other candidate is at maxRRPV; fall back to the demoted original
      // (nothing else can be chosen, so the query bought no real protection here)
    }
  }

  // The block actually being evicted now (victim_way) might carry a nonzero
  // reprieve_cnt from earlier sweeps (either this round's fallback, or this
  // could be a different line that itself was previously reprieved). If so,
  // its reprieve(s) never paid off in a genuine hit before it finally left
  // the cache: charge the set's streaming score for a wasted reprieve.
  if (get_reprieve_cnt(set, victim_way) > 0)
    bump_score(set, +2);

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g06_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    // A genuine LLC demand hit is strong evidence this line is truly useful.
    // If it had previously been cross-level reprieved (cnt > 0), credit the
    // set's streaming score for a productive reprieve before resetting the
    // counter, so this set's adaptive cap trends toward being more generous.
    if (get_reprieve_cnt(set, way) > 0)
      bump_score(set, -2);

    get_rrpv(set, way) = 0;
    get_reprieve_cnt(set, way) = 0;
  }
}

void cand_aware_s1_g06_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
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
