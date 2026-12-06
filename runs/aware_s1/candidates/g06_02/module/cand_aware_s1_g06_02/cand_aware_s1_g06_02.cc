#include "cand_aware_s1_g06_02.h"

#include <algorithm>
#include <array>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g06_02::cand_aware_s1_g06_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS), evict_counter(static_cast<std::size_t>(NUM_SET), 0), budget_used(static_cast<std::size_t>(NUM_SET), 0)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g06_02::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g06_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  // Amortized reprieve budget bookkeeping for this set. The budget resets
  // once every EPOCH_LEN evictions in this set, limiting how many times a
  // persistently-resident-but-LLC-cold block can be rescued, which keeps
  // streaming sets (lbm/roms) from wasting eviction attempts forever while
  // still letting genuinely hot blocks (wrf/mcf/cactusADM) get rescued
  // each epoch.
  auto sidx = static_cast<std::size_t>(set);
  if (evict_counter[sidx] == 0)
    budget_used[sidx] = 0;
  evict_counter[sidx] = static_cast<uint8_t>((evict_counter[sidx] + 1) % EPOCH_LEN);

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

    // If this set's reprieve budget is exhausted for the current epoch,
    // do not even issue the upper-level query: evict immediately.
    if (budget_used[sidx] >= MAX_REPRIEVES_PER_EPOCH)
      break;

    // Inclusion-aware second look: is the upper-level hierarchy still
    // actively using this block even though it shows no LLC-level reuse?
    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (resident && rereferenced) {
      // Give it a reprieve instead of evicting: it still ages out later
      // if upper-level interest fades. Consume one unit of this set's
      // amortized budget.
      rrpv_values[static_cast<std::size_t>(set_begin + victim_way)] = maxRRPV - 1;
      excluded[static_cast<std::size_t>(victim_way)] = true;
      ++budget_used[sidx];
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g06_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;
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

void cand_aware_s1_g06_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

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
