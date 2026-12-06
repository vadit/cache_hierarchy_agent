#include "cand_unaware_s1_g01_00.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g01_00::cand_unaware_s1_g01_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), offset_bits(static_cast<unsigned>(cache->OFFSET_BITS)),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET))
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g01_00::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint16_t cand_unaware_s1_g01_00::get_addr_tag(champsim::address full_addr, unsigned off_bits)
{
  uint64_t raw = full_addr.to<uint64_t>() >> off_bits;
  return static_cast<uint16_t>(raw & 0xFFFFu);
}

uint16_t cand_unaware_s1_g01_00::get_ip_tag(champsim::address ip) { return static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFu); }

// find replacement victim
//
// Instead of blindly picking the globally-highest-RRPV block, we first look
// for a victim among the blocks that have NOT registered a demand hit in the
// LLC since they were filled (current_set[way].reused == false). This bit is
// ground truth (unlike the PC-signature prediction used at fill time) and is
// especially valuable under an inclusive hierarchy: a block that keeps the L1/L2
// warm but rarely touches the LLC will still show reused == true on the rare
// occasion it is hit here, and we want to protect it from eviction longer than
// RRPV alone would suggest, in order to reduce costly inclusion-driven
// back-invalidations of lines still live in the upper levels. We only fall back
// to evicting a reused block when every way in the set has been reused since
// its last fill.
long cand_unaware_s1_g01_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  long global_max_way = 0;
  int global_max_rrpv = get_rrpv(set, 0);

  long best_unreused_way = -1;
  int best_unreused_rrpv = -1;

  for (long way = 0; way < NUM_WAY; ++way) {
    int rrpv = get_rrpv(set, way);

    if (rrpv > global_max_rrpv) {
      global_max_rrpv = rrpv;
      global_max_way = way;
    }

    if (!current_set[way].reused && rrpv > best_unreused_rrpv) {
      best_unreused_rrpv = rrpv;
      best_unreused_way = way;
    }
  }

  long victim = (best_unreused_way >= 0) ? best_unreused_way : global_max_way;

  // age all lines uniformly, as in classic SRRIP, so that the highest RRPV in
  // the set reaches maxRRPV. This keeps the counters bounded and preserves the
  // relative ordering used above (the victim choice above is unaffected by a
  // uniform shift).
  if (auto rrpv_update = maxRRPV - global_max_rrpv; rrpv_update != 0)
    for (long way = 0; way < NUM_WAY; ++way)
      get_rrpv(set, way) += rrpv_update;

  assert(victim >= 0 && victim < NUM_WAY);
  return victim;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g01_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  // update sampler
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    uint16_t addr_tag = get_addr_tag(full_addr, offset_bits);

    // check hit
    auto match = std::find_if(s_set_begin, s_set_end, [addr_tag](auto x) { return x.valid && x.addr_tag == addr_tag; });
    if (match != s_set_end) {
      auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->addr_tag = addr_tag;
      match->ip_tag = get_ip_tag(ip);
      match->used = false;
    }

    // update LRU state (narrow timestamp, only needs relative ordering within the sampled set)
    match->last_used = static_cast<uint8_t>(access_count++ & 0xFFu);
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g01_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  // SHIP prediction
  auto SHCT_idx = static_cast<std::size_t>(get_ip_tag(ip)) % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
