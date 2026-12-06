#include "cand_unaware_s1_g02_00.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_unaware_s1_g02_00::cand_unaware_s1_g02_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), offset_bits(static_cast<unsigned>(cache->OFFSET_BITS)),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV), set_categorizer(champsim::msl::get_sample_rate(NUM_SET))
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g02_00::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint16_t cand_unaware_s1_g02_00::get_addr_tag(champsim::address full_addr, unsigned off_bits)
{
  uint64_t raw = full_addr.to<uint64_t>() >> off_bits;
  return static_cast<uint16_t>(raw & 0xFFFFu);
}

uint16_t cand_unaware_s1_g02_00::get_ip_tag(champsim::address ip) { return static_cast<uint16_t>(ip.to<uint64_t>() & 0xFFFFu); }

cand_unaware_s1_g02_00::CANDIDATE_SetType cand_unaware_s1_g02_00::get_set_type(long set) const
{
  long r = set % LEADER_PERIOD;
  if (r == LEADER_TIEBREAK_OFFSET)
    return CANDIDATE_SetType::LEADER_TIEBREAK;
  if (r == LEADER_PLAIN_OFFSET)
    return CANDIDATE_SetType::LEADER_PLAIN;
  return CANDIDATE_SetType::FOLLOWER;
}

bool cand_unaware_s1_g02_00::tiebreak_enabled(long set) const
{
  CANDIDATE_SetType st = get_set_type(set);
  if (st == CANDIDATE_SetType::LEADER_TIEBREAK)
    return true;
  if (st == CANDIDATE_SetType::LEADER_PLAIN)
    return false;
  // follower: pick whichever leader variant currently has fewer misses
  return psel < PSEL_MID;
}

// find replacement victim
//
// Standard SRRIP aging (bring the maximum RRPV in the set up to maxRRPV).
// Among the ways tied at maxRRPV after aging, if the tie-break is enabled for
// this set we prefer to evict a way that has never registered a demand hit
// in the LLC (reused == false) over one that has, protecting blocks that are
// likely still live in the L1/L2 from becoming costly inclusion victims. A
// small set-dueling mechanism (see tiebreak_enabled) decides, per set,
// whether this tie-break should be applied at all, so traces where it hurts
// (e.g. roms_s) can fall back to plain RRIP victim selection.
long cand_unaware_s1_g02_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                   champsim::address full_addr, access_type type)
{
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto max_it = std::max_element(begin, end);
  int max_rrpv = *max_it;
  if (auto rrpv_update = maxRRPV - max_rrpv; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  bool use_tiebreak = tiebreak_enabled(set);

  long best_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (*std::next(begin, w) == maxRRPV) {
      if (best_way == -1)
        best_way = w;
      if (use_tiebreak && !current_set[w].reused) {
        best_way = w;
        break;
      }
    }
  }

  assert(best_way >= 0);
  assert(best_way < NUM_WAY);
  return best_way;
}

// called on every cache hit and cache fill (and on misses, with way == NUM_WAY)
void cand_unaware_s1_g02_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  // SHiP-lite sampler/SHCT training, identical mechanism to the parents.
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

  // Miss: train the PSEL duel counter from the two leader-set groups, using
  // only demand requests (LOAD/RFO) so that the signal tracks user-visible
  // misses rather than prefetch/writeback traffic.
  if (type == access_type::LOAD || type == access_type::RFO) {
    CANDIDATE_SetType st = get_set_type(set);
    if (st == CANDIDATE_SetType::LEADER_TIEBREAK) {
      psel = std::min(psel + 1, PSEL_MAX);
    } else if (st == CANDIDATE_SetType::LEADER_PLAIN) {
      psel = std::max(psel - 1, 0);
    }
  }
}

void cand_unaware_s1_g02_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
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
