#include "cand_unaware_s1_g05_04.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g05_04::cand_unaware_s1_g05_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      hot_bit(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g05_04::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g05_04::get_hot(long set, long way) { return hot_bit.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// Re-derive the SHiP "predicted live" status for a given IP using the
// *current* state of the SHCT. This is used both at fill time and at hit
// time so that a block's protection status can track the evolving
// confidence of its signature rather than being frozen forever at fill.
bool cand_unaware_s1_g05_04::predict_hot(uint32_t triggering_cpu, champsim::address ip)
{
  using namespace champsim::data::data_literals;
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
  bool predicted_dead = SHCT[triggering_cpu][SHCT_idx].is_max();
  return !predicted_dead;
}

// find replacement victim
//
// Builds on the parent's "protect reused blocks" idea, but gates the
// protection by the SHiP confidence, now re-evaluated dynamically (see
// update_replacement_state) rather than frozen at fill time. A block is
// only shielded from both direct eviction (tie-break among RRPV==maxRRPV
// candidates) and from the aging-skip during the RRIP sweep if it is BOTH
// reused (hit again in the LLC since fill) AND currently classified as
// "hot" by the latest SHCT lookup for its most recent accessing IP. This
// lets blocks regain or lose protection as their signature's predicted
// usefulness changes over time, avoiding the pathology where a stale,
// frozen cold classification (or a frozen hot classification that later
// turns out wrong) causes either premature eviction of useful blocks or
// indefinite lingering of now-useless ones.
long cand_unaware_s1_g05_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        bool protected_block = current_set[w].reused && get_hot(set, w);
        if (!protected_block) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1)
      return victim;
    if (any_at_max != -1)
      return any_at_max; // all maxRRPV candidates are protected; must still evict one

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1; // safety: force progress if something unexpected happened

    bool progressed = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      bool protected_block = current_set[w].reused && get_hot(set, w);
      if (!protected_block) {
        *std::next(begin, w) += delta;
        progressed = true;
      }
    }
    if (!progressed) {
      for (long w = 0; w < NUM_WAY; ++w)
        *std::next(begin, w) += delta;
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g05_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    // Dynamically re-evaluate hot/cold classification on every hit using
    // the current SHCT state and the IP of this access, instead of
    // leaving the fill-time classification frozen forever.
    if (access_type{type} != access_type::WRITE)
      get_hot(set, way) = predict_hot(triggering_cpu, ip) ? 1 : 0;
  }
}

void cand_unaware_s1_g05_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_hot(set, way) = 0; // no PC signature available; not eligible for protection
    return;
  }

  // SHIP prediction at fill time
  bool hot = predict_hot(triggering_cpu, ip);

  get_rrpv(set, way) = hot ? (maxRRPV - 1) : maxRRPV;
  get_hot(set, way) = hot ? 1 : 0;
}
