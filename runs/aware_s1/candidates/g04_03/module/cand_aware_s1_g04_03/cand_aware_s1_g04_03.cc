#include "cand_aware_s1_g04_03.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g04_03::cand_aware_s1_g04_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g04_03::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g04_03::get_reprieve_cnt(long set, long way) { return reprieve_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g04_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  // Cross-level protection with a bounded saturating reprieve counter: an
  // LLC-dead-looking block may still be hammered by the L2/L1, which never
  // shows up as an LLC hit. Evicting it causes a back-invalidation that costs
  // an upper-level miss on the very next access. We query upper-level
  // residency/reuse only while this line still has reprieve budget left
  // (counter < MAX_REPRIEVE); each successful reprieve increments the
  // counter, and once it saturates we evict immediately without even issuing
  // the query, bounding both false protection and extra query traffic on
  // pure streaming lines while still tolerating several reprieves for lines
  // that are genuinely still reused upstream.
  auto& cnt = get_reprieve_cnt(set, victim_way);
  if (cnt < MAX_REPRIEVE) {
    const auto& cand = current_set[victim_way];
    if (cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
      *victim = maxRRPV - 1;
      auto victim2 = std::max_element(begin, end);
      if (*victim2 == maxRRPV) {
        cnt = static_cast<uint8_t>(cnt + 1); // consume one unit of reprieve budget
        victim_way = std::distance(begin, victim2);
      }
      // otherwise no other candidate is at maxRRPV; fall back to the demoted original
      // (nothing else can be chosen, so the query bought no real protection here)
    }
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g04_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    // A genuine LLC demand hit is strong evidence this line is truly useful,
    // not just a streaming/strided artifact that happened to be upper-level
    // resident. Reset its reprieve budget so it can again be protected a
    // full MAX_REPRIEVE times if it goes quiet at the LLC in the future.
    get_reprieve_cnt(set, way) = 0;
  }
}

void cand_aware_s1_g04_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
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
