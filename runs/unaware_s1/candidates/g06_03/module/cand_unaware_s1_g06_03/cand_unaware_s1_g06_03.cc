#include "cand_unaware_s1_g06_03.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g06_03::cand_unaware_s1_g06_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g06_03::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_unaware_s1_g06_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line (standard SRRIP aging step)
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  // Determine which tie-break policy this set should use:
  //   mod == 0                 -> leader set A: always use reused-based tie-break
  //   mod == LEADER_MODULUS/2  -> leader set B: always use plain-SRRIP (no tiebreak)
  //   otherwise                -> follower: use the sticky, hysteresis-filtered global decision
  long mod = set % LEADER_MODULUS;
  bool use_reused_tiebreak;
  if (mod == 0) {
    use_reused_tiebreak = true;
  } else if (mod == LEADER_MODULUS / 2) {
    use_reused_tiebreak = false;
  } else {
    use_reused_tiebreak = decision;
  }

  long best_way = -1;
  if (use_reused_tiebreak) {
    // Among ways tied at maxRRPV, prefer to evict a never-reused way over a
    // previously-reused one, to protect blocks likely still cached in L2/L1.
    for (long w = 0; w < NUM_WAY; ++w) {
      if (*std::next(begin, w) == maxRRPV) {
        if (best_way == -1)
          best_way = w;
        if (!current_set[w].reused) {
          best_way = w;
          break;
        }
      }
    }
  } else {
    // Plain SRRIP: evict the first way found at maxRRPV.
    for (long w = 0; w < NUM_WAY; ++w) {
      if (*std::next(begin, w) == maxRRPV) {
        best_way = w;
        break;
      }
    }
  }

  assert(best_way >= 0);
  assert(best_way < NUM_WAY);

  return best_way;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g06_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // update sampler
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    // widened partial tags: 24-bit address tag, 12-bit ip tag, to reduce
    // aliasing versus the previous 16-bit tags while staying compact.
    auto addr_tag_full = full_addr.slice_upper(sampler_tag_bits);
    uint32_t a_tag24 = static_cast<uint32_t>(addr_tag_full.template slice_lower<24_b>().template to<uint32_t>());
    uint16_t ip_tag12 = static_cast<uint16_t>(ip.template slice_lower<12_b>().template to<uint32_t>());

    // check hit
    auto match = std::find_if(s_set_begin, s_set_end, [a_tag24](auto x) { return x.valid && x.address_tag == a_tag24; });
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
      match->address_tag = a_tag24;
      match->ip_tag = ip_tag12;
      match->used = false;
    }

    // update LRU state (8-bit recency counter)
    match->last_used = static_cast<uint8_t>(access_count & 0xFFu);
    ++access_count;
  }

  // Sticky, hysteresis-filtered set-dueling: train PSEL from the real
  // LLC hit/miss outcome on dedicated leader sets, but only let the
  // follower-set decision flip when PSEL saturates at a full extreme
  // (0 or PSEL_MAX). This acts as a long averaging window plus a dead
  // band around the midpoint, filtering noise from unrelated miss
  // causes (compulsory/capacity misses) that have nothing to do with
  // the tie-break choice, while still reacting to a clear, sustained
  // majority signal. After a flip, PSEL is reset to the midpoint so a
  // full swing is required again before flipping back.
  if (!hit) {
    long mod = set % LEADER_MODULUS;
    if (mod == 0) {
      // leader A (always reused-tiebreak) suffered a miss -> push toward B
      if (PSEL > 0) {
        --PSEL;
        if (PSEL == 0) {
          decision = false;
          PSEL = PSEL_RESET;
        }
      }
    } else if (mod == LEADER_MODULUS / 2) {
      // leader B (always plain-SRRIP) suffered a miss -> push toward A
      if (PSEL < PSEL_MAX) {
        ++PSEL;
        if (PSEL == PSEL_MAX) {
          decision = true;
          PSEL = PSEL_RESET;
        }
      }
    }
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g06_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction using compact 12-bit ip tag
  uint16_t ip_tag12 = static_cast<uint16_t>(ip.template slice_lower<12_b>().template to<uint32_t>());
  auto SHCT_idx = static_cast<std::size_t>(ip_tag12) % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
