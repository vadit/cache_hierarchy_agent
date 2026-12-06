#include "cand_unaware_s1_g03_00.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g03_00::cand_unaware_s1_g03_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      l2_resident(static_cast<std::size_t>(NUM_SET * NUM_WAY), 1), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g03_00::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_unaware_s1_g03_00::get_resident(long set, long way) const { return l2_resident.at(static_cast<std::size_t>(set * NUM_WAY + way)) != 0; }

void cand_unaware_s1_g03_00::set_resident(long set, long way, bool value)
{
  l2_resident.at(static_cast<std::size_t>(set * NUM_WAY + way)) = value ? 1 : 0;
}

// find replacement victim
long cand_unaware_s1_g03_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line (standard SRRIP aging step)
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  // Among ways tied at maxRRPV after aging, pick the eviction candidate with
  // the strongest evidence that the inclusion victim will be harmless:
  //  rank 2: definitely not resident in L2 (we saw its writeback) -> safest
  //  rank 1: resident-maybe but never reused in the LLC
  //  rank 0: resident-maybe and previously reused in the LLC -> least preferred
  long best_way = -1;
  int best_rank = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (*std::next(begin, w) != maxRRPV)
      continue;

    int rank;
    if (!get_resident(set, w))
      rank = 2;
    else if (!current_set[w].reused)
      rank = 1;
    else
      rank = 0;

    if (rank > best_rank) {
      best_rank = rank;
      best_way = w;
    }
  }

  assert(best_way >= 0);
  assert(best_way < NUM_WAY);
  return best_way;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g03_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    if (access_type{type} == access_type::WRITE) {
      // This is an L2 writeback hit: the L2 just evicted this exact block,
      // so it is now known to NOT be resident in L2/L1 anymore. Do not treat
      // this as a demand reuse signal (don't reset RRPV), just update the
      // residency belief so this block becomes a safer eviction candidate.
      set_resident(set, way, false);
    } else {
      // Demand hit (LOAD/RFO/PREFETCH/TRANSLATION): L2 holds this block again.
      set_resident(set, way, true);
      get_rrpv(set, way) = 0;
    }
  }
}

void cand_unaware_s1_g03_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access (should not normally occur as a fill under full
  // inclusion, but handle defensively)
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    set_resident(set, way, false);
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;

  // Newly fetched on behalf of an L2 miss: L2 now holds this block.
  set_resident(set, way, true);
}
