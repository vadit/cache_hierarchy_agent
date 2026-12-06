#include "cand_aware_s1_g05_05.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g05_05::cand_aware_s1_g05_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      SAMPLE_SETS(std::max<long>(1, NUM_SET / SAMPLE_RATE)),
      sampler(static_cast<std::size_t>(SAMPLE_SETS * NUM_WAY) * NUM_CPUS),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_counts(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      predicted_hot_flags(static_cast<std::size_t>(NUM_SET * NUM_WAY), false),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g05_05::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g05_05::get_reprieve_count(long set, long way) { return reprieve_counts.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool& cand_aware_s1_g05_05::get_predicted_hot(long set, long way)
{
  // std::vector<bool> doesn't return a real reference; use a thread-local proxy trick instead.
  // Since this is single-threaded and deterministic, we can safely cast through a static buffer.
  static thread_local bool dummy;
  dummy = predicted_hot_flags[static_cast<std::size_t>(set * NUM_WAY + way)];
  return dummy;
}

// find replacement victim
long cand_aware_s1_g05_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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
  // that costs an upper-level miss on the very next access. Check whether the chosen
  // candidate is currently resident and being re-referenced upstream; if so, give it a
  // reprieve and pick the next-best candidate instead. To avoid indefinitely protecting
  // lines in streaming patterns, each resident block may receive only a limited number
  // of such reprieves during its lifetime in the cache. The cap is informed by the
  // block's own SHiP insertion prediction: blocks SHiP already believed would be reused
  // (inserted "live") get more reprieve budget than blocks SHiP believed were dead,
  // since the latter are more likely to be false positives from streaming access
  // patterns that merely look locally active at the L2.
  uint8_t& reprieve_cnt = get_reprieve_count(set, victim_way);
  bool hot = predicted_hot_flags[static_cast<std::size_t>(set * NUM_WAY + victim_way)];
  uint8_t cap = hot ? HOT_REPRIEVE_CAP : COLD_REPRIEVE_CAP;

  if (reprieve_cnt < cap) {
    const auto& cand = current_set[victim_way];
    if (cand.valid && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
      *victim = maxRRPV - 1;
      reprieve_cnt++;
      auto victim2 = std::max_element(begin, end);
      if (*victim2 == maxRRPV)
        victim_way = std::distance(begin, victim2);
      // otherwise no other candidate is at maxRRPV; fall back to the demoted original
    }
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g05_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

void cand_aware_s1_g05_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // new block starts with a fresh reprieve budget
  get_reprieve_count(set, way) = 0;

  // handle writeback access: no IP info available, treat conservatively as "cold"
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    predicted_hot_flags[static_cast<std::size_t>(set * NUM_WAY + way)] = false;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  bool predicted_dead = SHCT[triggering_cpu][SHCT_idx].is_max();
  get_rrpv(set, way) = predicted_dead ? maxRRPV : maxRRPV - 1;
  predicted_hot_flags[static_cast<std::size_t>(set * NUM_WAY + way)] = !predicted_dead;
}
