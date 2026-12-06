#include "cand_aware_s1_g02_05.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g02_05::cand_aware_s1_g02_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      doa_bits(static_cast<std::size_t>(NUM_SET * NUM_WAY), false),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS), view(cache)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g02_05::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_aware_s1_g02_05::get_doa(long set, long way) { return doa_bits.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

void cand_aware_s1_g02_05::set_doa(long set, long way, bool v) { doa_bits.at(static_cast<std::size_t>(set * NUM_WAY + way)) = v; }

// find replacement victim
long cand_aware_s1_g02_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  long way = std::distance(begin, victim);

  // Inclusion-aware protection: in an inclusive LLC, evicting a block that
  // the L1/L2 are still actively re-referencing forces a back-invalidation
  // that also removes useful data from the upper levels. We give the
  // selected candidate one more chance if it is still resident and has
  // been re-referenced upstream, BUT ONLY if SHiP did not already predict
  // this block to be dead-on-arrival at fill time. This avoids rescuing
  // streaming/thrashing blocks that SHiP correctly identified as unlikely
  // to be reused, which was the main source of regression when the
  // reprieve was granted unconditionally.
  if (!get_doa(set, way)) {
    champsim::address victim_block_addr = current_set[way].address;
    if (view.upper_resident(victim_block_addr) && view.upper_rereferenced(victim_block_addr)) {
      *victim = 0; // reset priority, as if it had just been hit
      auto victim2 = std::max_element(begin, end);
      way = std::distance(begin, victim2);
    }
  }

  assert(way >= 0 && way < NUM_WAY);
  return way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g02_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

void cand_aware_s1_g02_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    set_doa(set, way, false);
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  bool predicted_dead = SHCT[triggering_cpu][SHCT_idx].is_max();

  get_rrpv(set, way) = maxRRPV - 1;
  if (predicted_dead)
    get_rrpv(set, way) = maxRRPV;

  set_doa(set, way, predicted_dead);
}
