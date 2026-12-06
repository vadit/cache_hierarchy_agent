#include "cand_aware_s1_g08_02.h"

#include <algorithm>
#include <array>
#include <cassert>

#include "champsim.h"

uint16_t cand_aware_s1_g08_02::hash16(uint64_t v)
{
  v ^= v >> 32;
  v ^= v >> 16;
  return static_cast<uint16_t>(v);
}

// initialize replacement state
cand_aware_s1_g08_02::cand_aware_s1_g08_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), SAMPLER_WAYS(std::max<long>(1, NUM_WAY / 2)), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(SAMPLER_WAYS)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_budget(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET))
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g08_02::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g08_02::get_reprieve_budget(long set, long way) { return reprieve_budget.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g08_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  std::array<bool, MAX_WAYS_SUPPORTED> excluded{};

  long victim_way = -1;
  for (int attempt = 0; attempt <= MAX_PROTECT_CHECKS; ++attempt) {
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

    if (attempt == MAX_PROTECT_CHECKS)
      break; // final attempt: force eviction, no further query

    bool out_of_budget = (get_reprieve_budget(set, victim_way) == 0);

    // Free, zero-storage ground-truth signal: the cache_block's "reused"
    // bit (already part of the baseline hardware block state, not added by
    // us) records whether this block has had a genuine LLC demand hit
    // since it was filled. If the fill-time SHiP prediction said "dead on
    // arrival" (budget exhausted) but the block has in fact been reused at
    // the LLC itself, that stale prediction was likely wrong (common on
    // noisy/aliased PCs such as wrf/omnetpp) -- so still spend one
    // verification query on the upper levels before giving up on it,
    // instead of evicting blindly.
    bool locally_proven_useful = current_set[victim_way].reused;

    if (out_of_budget && !locally_proven_useful) {
      break; // no budget and no local evidence of usefulness: evict now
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
      if (!out_of_budget)
        get_reprieve_budget(set, victim_way) = 0;
      // if out_of_budget but locally_proven_useful, the budget stays at 0:
      // the bonus rescue is granted purely on the strength of the local
      // "reused" evidence and is not counted against (or replenished by)
      // the SHiP-derived budget.
      excluded[static_cast<std::size_t>(victim_way)] = true;
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g08_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;

  // update sampler (reduced associativity: SAMPLER_WAYS entries per sampled set)
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin =
        std::next(std::begin(sampler), s_idx * SAMPLER_WAYS + champsim::msl::get_num_samples(NUM_SET) * SAMPLER_WAYS * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, SAMPLER_WAYS);

    uint16_t addr_tag = hash16(full_addr.to<uint64_t>());
    uint16_t ip_tag = hash16(ip.to<uint64_t>());

    // check hit (hashed-tag match within the sampled set)
    auto match = std::find_if(s_set_begin, s_set_end, [addr_tag](auto x) { return x.valid && x.addr_tag == addr_tag; });
    if (match != s_set_end) {
      auto SHCT_idx = match->ip_tag % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = match->ip_tag % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->addr_tag = addr_tag;
      match->ip_tag = ip_tag;
      match->used = false;
    }

    // update small LRU stamp (narrow counter, wraps intentionally: only
    // relative order within the few sampler ways matters)
    match->last_used = static_cast<uint8_t>(access_count++);
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    // A genuine LLC demand hit proves this block is truly useful: grant it
    // the maximum future reprieve budget so it can again be protected if it
    // later becomes a borderline candidate (helps mcf_s/wrf-style
    // multi-pass reuse that a flat/low cap would otherwise punish).
    get_reprieve_budget(set, way) = static_cast<uint8_t>(BUDGET_MAX);
  }
}

void cand_aware_s1_g08_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // handle writeback access: no SHiP IP signal available, grant a neutral budget
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_reprieve_budget(set, way) = NEUTRAL_BUDGET;
    return;
  }

  // SHIP prediction
  auto SHCT_idx = hash16(ip.to<uint64_t>()) % SHCT_PRIME;
  auto counter_val = static_cast<unsigned>(SHCT[triggering_cpu][SHCT_idx].value());

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;

  // Confidence-driven reprieve budget: blocks whose inserting IP has a low
  // SHCT counter (predicted to be reused) get a single cross-level rescue
  // chance; blocks with a high counter (predicted dead-on-arrival) get
  // none. This replaces a flat per-block cap with one tied directly to the
  // existing SHiP reuse confidence, at no extra storage cost. A block that
  // is later actually reused at the LLC despite being predicted dead still
  // gets a chance to be rescued -- see the "locally_proven_useful" override
  // in find_victim, which relies on the pre-existing block "reused" bit.
  get_reprieve_budget(set, way) = static_cast<uint8_t>(counter_val < (SHCT_MAX / 2 + 1) ? BUDGET_MAX : 0);
}
