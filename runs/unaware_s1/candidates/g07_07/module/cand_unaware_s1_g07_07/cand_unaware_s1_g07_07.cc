#include "cand_unaware_s1_g07_07.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g07_07::cand_unaware_s1_g07_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      grace_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g07_07::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
int& cand_unaware_s1_g07_07::get_grace(long set, long way) { return grace_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
//
// Builds on the parent's reused-bit protection, but bounds it with a small
// per-block "grace" counter. Every time a reused block is protected (either
// skipped during the RRIP aging sweep, or preferred for survival at
// eviction time), its grace counter increments. Once the counter saturates
// (GRACE_CAP), the block's protection lapses: it ages/evicts exactly like a
// never-reused block until a genuine LLC hit resets the counter to zero.
// This keeps strongly-reused blocks shielded for a bounded number of
// aging/eviction rounds (helping mcf/cactusADM-like workloads) while
// guaranteeing that a block which was reused once long ago but has since
// gone cold is not frozen in the cache forever (the failure mode that hurt
// omnetpp in the parent).
long cand_unaware_s1_g07_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto rrpv_begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto grace_begin = std::next(std::begin(grace_values), set * NUM_WAY);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    long exhausted = -1; // reused but grace budget used up: evict in preference to "still protected" reused blocks

    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(rrpv_begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        bool reused = current_set[w].reused;
        if (!reused) {
          victim = w;
          break;
        }
        int g = *std::next(grace_begin, w);
        if (g >= GRACE_CAP && exhausted == -1)
          exhausted = w;
      }
    }
    if (victim != -1)
      return victim;
    if (exhausted != -1)
      return exhausted;
    if (any_at_max != -1)
      return any_at_max; // all maxRRPV candidates are reused and still within their grace budget; must still evict one

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(rrpv_begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1; // safety: force progress if something unexpected happened

    bool progressed = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      bool reused = current_set[w].reused;
      int& g = *std::next(grace_begin, w);
      bool protect = reused && (g < GRACE_CAP);
      if (!protect) {
        *std::next(rrpv_begin, w) += delta;
        progressed = true;
      } else {
        g = std::min(g + 1, GRACE_CAP);
      }
    }
    if (!progressed) {
      for (long w = 0; w < NUM_WAY; ++w)
        *std::next(rrpv_begin, w) += delta;
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g07_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    get_grace(set, way) = 0; // proven reuse: reset the protection budget
  }
}

void cand_unaware_s1_g07_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  get_grace(set, way) = 0; // fresh block starts with a full protection budget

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
