#include "cand_unaware_s1_g08_05.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g08_05::cand_unaware_s1_g08_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      spared(static_cast<std::size_t>(NUM_SET * NUM_WAY), false), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g08_05::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

std::vector<bool>::reference cand_unaware_s1_g08_05::get_spared(long set, long way) { return spared.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_unaware_s1_g08_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  int max_val = *std::max_element(begin, end);

  // Among ways currently at the maximum RRPV, prefer to evict one that is
  // not "protected". A way is protected only if its reused bit is set AND
  // it still holds its one-time grace credit (spared == false). Blocks that
  // have already consumed their grace (spared == true) without earning a
  // fresh hit are treated the same as never-reused blocks: fully evictable.
  long victim_way = -1;
  long fallback_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (*std::next(begin, w) == max_val) {
      bool protected_flag = current_set[w].reused && !get_spared(set, w);
      if (fallback_way < 0)
        fallback_way = w;
      if (!protected_flag) {
        victim_way = w;
        break;
      }
    }
  }
  if (victim_way < 0)
    victim_way = fallback_way;

  // Any other max-RRPV way that was passed over this round because it was
  // protected (reused && not yet spared) now consumes its one-time grace
  // credit: it will be fully evictable at the next tie unless it earns a
  // fresh hit beforehand (which renews the credit in update_replacement_state).
  for (long w = 0; w < NUM_WAY; ++w) {
    if (w == victim_way)
      continue;
    if (*std::next(begin, w) == max_val) {
      if (current_set[w].reused && !get_spared(set, w))
        get_spared(set, w) = true;
    }
  }

  // SRRIP aging: shift the whole set so the current max reaches maxRRPV
  if (auto rrpv_update = maxRRPV - max_val; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g08_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    // A real LLC hit proves continued usefulness: renew this block's
    // one-time grace credit so it can be spared again at a future tie.
    get_spared(set, way) = false;
  }
}

void cand_unaware_s1_g08_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // New occupant starts with no consumed grace credit.
  get_spared(set, way) = false;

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
