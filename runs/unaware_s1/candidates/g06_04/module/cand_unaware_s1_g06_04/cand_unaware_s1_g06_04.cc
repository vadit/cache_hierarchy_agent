#include "cand_unaware_s1_g06_04.h"

#include <algorithm>
#include <cassert>
#include <random>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g06_04::cand_unaware_s1_g06_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g06_04::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
long cand_unaware_s1_g06_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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
  //   mod == LEADER_MODULUS/2   -> leader set B: always use plain-SRRIP (no tiebreak)
  //   otherwise                 -> follower: choose based on PSEL
  long mod = set % LEADER_MODULUS;
  bool use_reused_tiebreak;
  if (mod == 0) {
    use_reused_tiebreak = true;
  } else if (mod == LEADER_MODULUS / 2) {
    use_reused_tiebreak = false;
  } else {
    use_reused_tiebreak = (PSEL >= PSEL_MID);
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

  // NOTE: PSEL is trained in update_replacement_state() directly from real
  // LLC hit/miss outcomes on the leader sets, restricted to true demand
  // accesses (see below), which is a more accurate and less noisy signal
  // than using the victim's reused-bit as a proxy.

  return best_way;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g06_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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

  // Standard set-dueling PSEL training: use the *real* LLC hit/miss outcome
  // on dedicated leader sets, restricted to genuine demand accesses
  // (LOAD/RFO). Writebacks (WRITE, ip==0) and translation accesses have
  // very different hit/miss characteristics unrelated to the reused-bit
  // tie-break decision quality and were found to inject noise into PSEL
  // convergence (hurting roms_s/omnetpp/wrf); excluding them yields a
  // cleaner signal for selecting between the two tie-break policies.
  bool is_demand = (access_type{type} == access_type::LOAD || access_type{type} == access_type::RFO);
  if (!hit && is_demand) {
    long mod = set % LEADER_MODULUS;
    if (mod == 0) {
      if (PSEL > 0)
        --PSEL;
    } else if (mod == LEADER_MODULUS / 2) {
      if (PSEL < PSEL_MAX)
        ++PSEL;
    }
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g06_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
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
