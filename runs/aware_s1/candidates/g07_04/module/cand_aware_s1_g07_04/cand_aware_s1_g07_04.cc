#include "cand_aware_s1_g07_04.h"

#include <algorithm>
#include <array>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g07_04::cand_aware_s1_g07_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS), reprieved_flag(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      pc_class(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
  global_waste_ctr.fill(0);
}

int& cand_aware_s1_g07_04::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g07_04::get_reprieved(long set, long way) { return reprieved_flag.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g07_04::get_pc_class(long set, long way) { return pc_class.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_aware_s1_g07_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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
      break; // out of attempts: force eviction

    // Per-PC-class gating: if this candidate's own fill-time PC signature has a
    // history of wasted reprieves, skip the cross-level query/second-look for
    // this specific block (even if other PC classes in the same set still
    // benefit from reprieves).
    uint8_t cls = pc_class[static_cast<std::size_t>(set_begin + victim_way)];
    if (global_waste_ctr[cls] >= WASTE_THRESHOLD)
      break;

    // Inclusion-aware second look: is the upper-level hierarchy still
    // actively using this block even though it shows no LLC-level reuse?
    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (resident && rereferenced) {
      uint8_t& rflag = reprieved_flag[static_cast<std::size_t>(set_begin + victim_way)];
      if (rflag) {
        // This block was already reprieved once and is being selected again as a
        // max-RRPV victim without ever earning an intervening LLC hit: the
        // reprieve was wasted. Blame this against its PC class, globally.
        auto& wc = global_waste_ctr[cls];
        wc = static_cast<uint8_t>(std::min<int>(WASTE_MAX, wc + 1));
        rflag = 0;
        break;
      }

      // Give it a reprieve instead of evicting: it still ages out later
      // if upper-level interest fades, and we will track whether it earns
      // a real LLC hit before being reconsidered.
      rrpv_values[static_cast<std::size_t>(set_begin + victim_way)] = maxRRPV - 1;
      rflag = 1;
      excluded[static_cast<std::size_t>(victim_way)] = true;
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g07_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

  if (hit) {
    // Reward a successful reprieve: the block was rescued from eviction and
    // then went on to earn a genuine LLC hit, so relax this PC-class's gate.
    uint8_t& rflag = get_reprieved(set, way);
    if (rflag) {
      uint8_t cls = get_pc_class(set, way);
      auto& wc = global_waste_ctr[cls];
      wc = static_cast<uint8_t>(wc > 0 ? wc - 1 : 0);
      rflag = 0;
    }
    get_rrpv(set, way) = 0;
  }
}

void cand_aware_s1_g07_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // a fresh fill starts with no reprieve history
  get_reprieved(set, way) = 0;

  using namespace champsim::data::data_literals;
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  // assign this block's PC-hash class, reused later to index the global
  // per-PC-class waste counter at eviction/hit time
  get_pc_class(set, way) = static_cast<uint8_t>(SHCT_idx & (NUM_PC_CLASSES - 1));

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  // SHIP prediction
  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
