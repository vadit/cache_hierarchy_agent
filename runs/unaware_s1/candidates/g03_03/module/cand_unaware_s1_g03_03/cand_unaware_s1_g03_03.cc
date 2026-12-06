#include "cand_unaware_s1_g03_03.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_unaware_s1_g03_03::cand_unaware_s1_g03_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), offset_bits(static_cast<unsigned>(cache->OFFSET_BITS)),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      pred_dead_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET))
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g03_03::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_unaware_s1_g03_03::get_pred_dead(long set, long way) { return pred_dead_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint16_t cand_unaware_s1_g03_03::get_addr_tag(champsim::address full_addr, unsigned off_bits)
{
  uint64_t raw = full_addr.to<uint64_t>() >> off_bits;
  return static_cast<uint16_t>(raw & 0xFFFFu);
}

uint16_t cand_unaware_s1_g03_03::get_ip_tag(champsim::address ip) { return static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFu); }

// find replacement victim
//
// Standard SRRIP aging (bring the maximum RRPV in the set up to maxRRPV).
// Among the ways tied at maxRRPV after aging, we rank candidates by a
// three-level priority that combines the free "reused" bit (has this block
// ever been hit in the LLC since fill) with the signature-level dead-block
// prediction that was already used to choose its insertion RRPV:
//   0 (most evictable): never reused in the LLC.
//   1: reused, but its PC signature was predicted dead at fill time -- the
//      single hit is likely a fluke for an overall low-reuse access pattern.
//   2 (most protected): reused, and its signature was predicted live.
// This is a strict refinement of a flat reused/not-reused tie-break: it
// keeps protecting genuinely hot blocks while no longer over-protecting
// reused blocks that belong to signatures the predictor is confident are
// mostly dead (the case that hurt streaming-heavy traces previously).
long cand_unaware_s1_g03_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                   champsim::address full_addr, access_type type)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto max_it = std::max_element(begin, end);
  int max_rrpv = *max_it;
  if (auto rrpv_update = maxRRPV - max_rrpv; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  long best_way = -1;
  int best_priority = 4;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (*std::next(begin, w) == maxRRPV) {
      if (best_way == -1)
        best_way = w;

      bool r = current_set[w].reused;
      bool d = get_pred_dead(set, w) != 0;
      int priority = 2;
      if (!r)
        priority = 0;
      else if (r && d)
        priority = 1;

      if (priority < best_priority) {
        best_priority = priority;
        best_way = w;
      }
    }
  }

  assert(best_way >= 0);
  assert(best_way < NUM_WAY);
  return best_way;
}

// called on every cache hit and cache fill (and on misses, with way == NUM_WAY)
void cand_unaware_s1_g03_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  (void)type;

  // SHiP-lite sampler/SHCT training, identical mechanism to the parent.
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    uint16_t addr_tag = get_addr_tag(full_addr, offset_bits);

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

    match->last_used = static_cast<uint8_t>(access_count++ & 0xFFu);
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    return;
  }
}

void cand_unaware_s1_g03_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // handle writeback access: no useful PC signature (ip == 0), treat as a
  // neutral, non-dead-predicted fill.
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_pred_dead(set, way) = 0;
    return;
  }

  // SHIP prediction
  auto SHCT_idx = static_cast<std::size_t>(get_ip_tag(ip)) % SHCT_PRIME;
  bool dead = SHCT[triggering_cpu][SHCT_idx].is_max();

  get_rrpv(set, way) = dead ? maxRRPV : (maxRRPV - 1);
  get_pred_dead(set, way) = dead ? 1 : 0;
}
