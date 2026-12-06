#include "cand_aware_s1_g08_06.h"

#include <algorithm>
#include <array>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g08_06::cand_aware_s1_g08_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), SAMPLER_WAYS(std::max<long>(1, NUM_WAY / 2)), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(SAMPLER_WAYS)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_count(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      distrust(static_cast<std::size_t>(NUM_SET), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g08_06::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g08_06::get_reprieve_count(long set, long way) { return reprieve_count.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g08_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto set_begin = set * NUM_WAY;

  // Standard SRRIP aging: bring the maximum RRPV up to maxRRPV
  int max_rrpv = -1;
  for (long w = 0; w < NUM_WAY; ++w)
    max_rrpv = std::max(max_rrpv, rrpv_values[static_cast<std::size_t>(set_begin + w)]);
  if (max_rrpv < maxRRPV) {
    int inc = maxRRPV - max_rrpv;
    for (long w = 0; w < NUM_WAY; ++w)
      rrpv_values[static_cast<std::size_t>(set_begin + w)] += inc;
  }

  // Adaptive gating: if this set's reprieve mechanism has recently proven
  // wasteful (rescued blocks that never produced a genuine LLC hit before
  // being evicted anyway -- typical of streaming sets such as lbm/roms_s),
  // disable the cross-level "second look" entirely for this eviction and
  // save the upper-level query traffic too. The distrust counter is also
  // continuously decayed in the background (see update_replacement_state),
  // so gating here is temporary rather than a permanent lock-out.
  bool gate_reprieve = (distrust[static_cast<std::size_t>(set)] >= DISTRUST_THRESH);
  int max_attempts = gate_reprieve ? 0 : MAX_PROTECT_CHECKS;

  std::array<bool, MAX_WAYS_SUPPORTED> excluded{};

  long victim_way = -1;
  for (int attempt = 0; attempt <= max_attempts; ++attempt) {
    // find the highest-RRPV way among the non-excluded candidates
    int best = -1;
    long best_way = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (excluded[static_cast<std::size_t>(w)])
        continue;
      int r = rrpv_values[static_cast<std::size_t>(set_begin + w)];
      if (r > best) {
        best = r;
        best_way = w;
      }
    }
    victim_way = best_way;

    if (attempt == max_attempts)
      break; // final attempt: force eviction, no further query

    // If this block has already exhausted its reprieve budget for this
    // epoch (since fill or since its last genuine LLC hit), do not query
    // again: evict it now. This bounds repeated rescues of streaming /
    // non-converging upstream patterns while still allowing up to
    // MAX_REPRIEVES chances for genuinely multi-pass-reused blocks.
    if (get_reprieve_count(set, victim_way) >= MAX_REPRIEVES) {
      break;
    }

    // Inclusion-aware second look: is the upper-level hierarchy still
    // actively using this block even though it shows no LLC-level reuse?
    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (resident && rereferenced) {
      // Give it another reprieve instead of evicting: it still ages out
      // later if upper-level interest fades or the budget is exhausted.
      rrpv_values[static_cast<std::size_t>(set_begin + victim_way)] = maxRRPV - 1;
      get_reprieve_count(set, victim_way) += 1;
      excluded[static_cast<std::size_t>(victim_way)] = true;
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);

  // Track reprieve efficacy for this set: if the block we are about to
  // evict had been reprieved at some point in its lifetime but never went
  // on to earn a genuine LLC hit, that was a wasted rescue -- raise this
  // set's distrust so future reprieves are gated off until behaviour
  // changes (tracked by the decrement path in update_replacement_state and
  // the background round-robin decay).
  if (get_reprieve_count(set, victim_way) > 0 && distrust[static_cast<std::size_t>(set)] < DISTRUST_MAX) {
    distrust[static_cast<std::size_t>(set)] += 1;
  }

  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g08_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;
  using namespace champsim::data::data_literals;

  // Background round-robin refresh: on every LLC access (hit or miss),
  // decay exactly one set's reprieve-distrust counter. A full sweep over
  // all sets takes NUM_SET accesses, giving every set's gating state a
  // time-based recovery path that does not depend on it happening to earn
  // a genuine hit. Sets that keep wasting reprieves re-saturate faster
  // than this slow decay relieves them, so true streaming behaviour
  // (mcf_s, lbm, roms_s) stays gated, while bursty/intermittent reuse
  // (wrf, omnetpp) regains eligibility between bursts instead of being
  // locked out permanently.
  if (distrust[static_cast<std::size_t>(decay_ptr)] > 0)
    distrust[static_cast<std::size_t>(decay_ptr)] -= 1;
  decay_ptr = (decay_ptr + 1) % NUM_SET;

  // update sampler (reduced associativity: SAMPLER_WAYS entries per sampled set)
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin =
        std::next(std::begin(sampler), s_idx * SAMPLER_WAYS + champsim::msl::get_num_samples(NUM_SET) * SAMPLER_WAYS * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, SAMPLER_WAYS);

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
    // If this block had outstanding reprieves and is now scoring a genuine
    // LLC demand hit, that reprieve paid off: reward this set by reducing
    // its distrust counter so the reprieve mechanism stays (or becomes)
    // active here.
    if (get_reprieve_count(set, way) > 0 && distrust[static_cast<std::size_t>(set)] > 0) {
      distrust[static_cast<std::size_t>(set)] -= 1;
    }

    get_rrpv(set, way) = 0;
    // A genuine LLC demand hit proves this block is truly useful: reset its
    // reprieve budget so it can earn further protection in the future if it
    // later becomes a borderline candidate again.
    get_reprieve_count(set, way) = 0;
  }
}

void cand_aware_s1_g08_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // new residency period for this way: reset the reprieve budget
  get_reprieve_count(set, way) = 0;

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
