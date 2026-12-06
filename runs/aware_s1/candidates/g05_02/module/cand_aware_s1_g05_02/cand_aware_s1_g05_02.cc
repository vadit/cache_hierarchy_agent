#include "cand_aware_s1_g05_02.h"

#include <algorithm>
#include <array>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g05_02::cand_aware_s1_g05_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieved_flags(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g05_02::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g05_02::get_reprieved(long set, long way) { return reprieved_flags.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_aware_s1_g05_02::use_capped_policy(long set) const
{
  if (is_capped_leader(set))
    return true;
  if (is_uncapped_leader(set))
    return false;
  // follower sets: PSEL <= mid means the "capped" leader group has (relatively)
  // fewer misses, so prefer capped there; otherwise prefer uncapped.
  return PSEL <= PSEL_MID;
}

// find replacement victim
long cand_aware_s1_g05_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  bool capped = use_capped_policy(set);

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

    // Under the "capped" policy, once a block has already consumed its
    // single lifetime reprieve, skip the upper-level query entirely and
    // evict it immediately: this both saves query traffic and prevents
    // the same streaming/thrashing line from being rescued forever
    // (helps lbm, roms). Under the "uncapped" policy we always query, so
    // genuinely recurring upper-level reuse (mcf, wrf, cactusADM) keeps
    // getting protected.
    if (capped && get_reprieved(set, victim_way) != 0) {
      break;
    }

    // Inclusion-aware second look: is the upper-level hierarchy still
    // actively using this block even though it shows no LLC-level reuse?
    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (resident && rereferenced) {
      // Give it a reprieve instead of evicting: it still ages out later
      // if upper-level interest fades.
      rrpv_values[static_cast<std::size_t>(set_begin + victim_way)] = maxRRPV - 1;
      if (capped)
        get_reprieved(set, victim_way) = 1;
      excluded[static_cast<std::size_t>(victim_way)] = true;
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g05_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;
  using namespace champsim::data::data_literals;

  // Train the set-dueling PSEL counter on LLC misses observed in the
  // leader sets of each eviction-cap policy.
  if (!hit) {
    if (is_capped_leader(set)) {
      PSEL = std::min(PSEL + 1, PSEL_MAX);
    } else if (is_uncapped_leader(set)) {
      PSEL = std::max(PSEL - 1, 0);
    }
  }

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

void cand_aware_s1_g05_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // A newly filled block gets a fresh chance: it has not yet consumed its
  // single lifetime reprieve (only meaningful under the "capped" policy,
  // harmless to reset under "uncapped").
  get_reprieved(set, way) = 0;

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
