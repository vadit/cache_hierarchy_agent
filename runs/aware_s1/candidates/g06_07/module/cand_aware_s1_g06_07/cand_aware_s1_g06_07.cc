#include "cand_aware_s1_g06_07.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <iterator>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g06_07::cand_aware_s1_g06_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), SAMPLER_WAYS(NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(SAMPLER_WAYS)),
      rr_ptr(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS, 0),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_count(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g06_07::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g06_07::get_reprieve_count(long set, long way) { return reprieve_count.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g06_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

    // Bounded cross-level reprieve, unchanged from the parent: if this
    // block has already exhausted its reprieve budget, evict it now.
    if (get_reprieve_count(set, victim_way) >= MAX_REPRIEVES) {
      break;
    }

    // Inclusion-aware second look: is the upper-level hierarchy still
    // actively using this block even though it shows no LLC-level reuse?
    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (resident && rereferenced) {
      rrpv_values[static_cast<std::size_t>(set_begin + victim_way)] = maxRRPV - 1;
      get_reprieve_count(set, victim_way) += 1;
      excluded[static_cast<std::size_t>(victim_way)] = true;
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g06_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;
  using namespace champsim::data::data_literals;

  // SHiP sampler, now at FULL set-associativity (SAMPLER_WAYS == NUM_WAY).
  // Entries are compact: a 16-bit partial tag + a precomputed 14-bit SHCT
  // index, and eviction within a sampled set uses a cheap round-robin
  // pointer instead of a per-entry 64-bit LRU timestamp. This frees enough
  // storage to avoid the sampler aliasing/misclassification that a halved
  // associativity caused on lbm/roms_s/omnetpp, while keeping the rest of
  // the mechanism (reprieve logic, SHCT training) identical to the parent.
  if (set_categorizer.get_sample_category(set) == 0) {
    auto sample_rate = champsim::msl::get_sample_rate(NUM_SET);
    auto num_samples = champsim::msl::get_num_samples(NUM_SET);
    auto s_idx = set / sample_rate;

    std::size_t base = static_cast<std::size_t>(s_idx) * static_cast<std::size_t>(SAMPLER_WAYS)
                        + static_cast<std::size_t>(num_samples) * static_cast<std::size_t>(SAMPLER_WAYS) * triggering_cpu;
    auto s_set_begin = std::next(std::begin(sampler), static_cast<long>(base));
    auto s_set_end = std::next(s_set_begin, SAMPLER_WAYS);

    uint64_t tag_full = full_addr.slice_upper(sampler_tag_bits).to<uint64_t>();
    auto tag16 = static_cast<uint16_t>(tag_full & 0xFFFFu);

    auto cur_shct_idx = static_cast<uint16_t>(ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME);

    auto match = std::find_if(s_set_begin, s_set_end, [tag16](const auto& e) { return e.valid && e.tag == tag16; });

    if (match != s_set_end) {
      // Address already resident in the sampler: train the SHCT entry of
      // the IP that originally inserted it toward "not reused".
      SHCT[triggering_cpu][match->shct_idx] -= 1;
      match->used = true;
    } else {
      std::size_t rr_index = static_cast<std::size_t>(s_idx) + static_cast<std::size_t>(num_samples) * triggering_cpu;
      uint8_t victim_way = rr_ptr[rr_index];
      rr_ptr[rr_index] = static_cast<uint8_t>((victim_way + 1) % SAMPLER_WAYS);
      match = std::next(s_set_begin, victim_way);

      if (!match->used) {
        SHCT[triggering_cpu][match->shct_idx] += 1;
      }

      match->valid = true;
      match->tag = tag16;
      match->shct_idx = cur_shct_idx;
      match->used = false;
    }
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    // A genuine LLC demand hit proves this block is truly useful: reset its
    // reprieve budget so it can earn further protection in the future.
    get_reprieve_count(set, way) = 0;
  }
}

void cand_aware_s1_g06_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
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
