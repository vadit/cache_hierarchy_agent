#include "cand_unaware_s1_g04_07.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g04_07::cand_unaware_s1_g04_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      protect_once(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g04_07::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g04_07::get_protect(long set, long way) { return protect_once.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
//
// Step 1 (from Parent B): if any way is already at RRPV==maxRRPV, prefer
// evicting one that was never reused in the LLC; fall back to the first
// max-RRPV way only if every candidate has been reused.
//
// Step 2 (bounded version of Parent A): if nothing has reached maxRRPV yet,
// age the set. During this aging sweep, a block that is currently "reused"
// is allowed to skip the increment exactly once since its last hit/fill
// (tracked by the protect_once flag). This shields genuinely hot,
// inclusion-sensitive blocks from drifting to eviction on a single aging
// pass, but — unlike Parent A — does NOT protect it on every subsequent
// sweep, so a reused block that has gone stale (no further hits) still ages
// out within a bounded number of sweeps instead of being retained forever
// (the failure mode that hurt omnetpp in Parent A).
long cand_unaware_s1_g04_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto base = static_cast<std::size_t>(set * NUM_WAY);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = rrpv_values[base + static_cast<std::size_t>(w)];
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        if (!current_set[w].reused) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1)
      return victim;
    if (any_at_max != -1)
      return any_at_max; // all maxRRPV candidates have been reused; must still evict one

    // No block has reached maxRRPV yet: age the set.
    int max_val = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      max_val = std::max(max_val, rrpv_values[base + static_cast<std::size_t>(w)]);
    int delta = maxRRPV - max_val;
    if (delta <= 0)
      delta = 1; // safety: force progress

    bool progressed = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      auto idx = base + static_cast<std::size_t>(w);
      bool protect = current_set[w].reused && (protect_once[idx] == 0);
      if (protect) {
        protect_once[idx] = 1; // consume the one-time protection token
      } else {
        int nv = rrpv_values[idx] + delta;
        rrpv_values[idx] = std::min(nv, maxRRPV);
        progressed = true;
      }
    }
    if (!progressed) {
      // Every block was protected this round; force a full age to
      // guarantee a maxRRPV candidate appears and the loop terminates.
      for (long w = 0; w < NUM_WAY; ++w) {
        auto idx = base + static_cast<std::size_t>(w);
        rrpv_values[idx] = std::min(rrpv_values[idx] + delta, maxRRPV);
      }
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  for (long w = 0; w < NUM_WAY; ++w)
    if (rrpv_values[base + static_cast<std::size_t>(w)] == maxRRPV)
      return w;
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g04_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
    // A fresh hit refills the one-time aging-skip protection budget.
    get_protect(set, way) = 0;
  }
}

void cand_unaware_s1_g04_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // A newly filled block starts with a clean protection budget.
  get_protect(set, way) = 0;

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
