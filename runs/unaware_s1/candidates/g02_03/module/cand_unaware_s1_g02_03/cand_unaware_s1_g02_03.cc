#include "cand_unaware_s1_g02_03.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g02_03::cand_unaware_s1_g02_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g02_03::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_unaware_s1_g02_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line (standard SRRIP aging step)
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  // Decide, via set-dueling, whether to apply the reused-bit tiebreak
  // (Policy A) or plain RRIP selection that ignores the reused bit
  // (Policy B). Leader sets permanently run one policy; all other sets
  // follow whichever policy's leader group currently shows fewer misses
  // (tracked by the global PSEL counter, updated in
  // update_replacement_state).
  bool use_reused_tiebreak;
  if (is_leader_A(set))
    use_reused_tiebreak = true;
  else if (is_leader_B(set))
    use_reused_tiebreak = false;
  else
    use_reused_tiebreak = (psel >= PSEL_INIT);

  long best_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (*std::next(begin, w) == maxRRPV) {
      if (best_way == -1)
        best_way = w;
      if (use_reused_tiebreak && !current_set[w].reused) {
        best_way = w;
        break;
      }
      if (!use_reused_tiebreak) {
        // plain RRIP: take the first way found and stop immediately
        break;
      }
    }
  }

  assert(best_way >= 0);
  assert(best_way < NUM_WAY);
  return best_way;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g02_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

  // Set-dueling feedback: on a miss, adjust PSEL based on which leader
  // group this set belongs to. A miss in a Policy-A leader set nudges
  // PSEL toward Policy B; a miss in a Policy-B leader set nudges PSEL
  // toward Policy A.
  if (!hit) {
    if (is_leader_A(set)) {
      if (psel > 0)
        --psel;
    } else if (is_leader_B(set)) {
      if (psel < PSEL_MAX)
        ++psel;
    }
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g02_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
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
