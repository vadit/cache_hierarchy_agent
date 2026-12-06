#include "cand_unaware_s1_g04_06.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g04_06::cand_unaware_s1_g04_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      sig_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0)
{
  SHCT.fill(SHCT_MAX / 2); // neutral starting confidence
}

uint8_t& cand_unaware_s1_g04_06::get_rrpv(long set, long way)
{
  return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

uint8_t& cand_unaware_s1_g04_06::get_sig(long set, long way)
{
  return sig_values.at(static_cast<std::size_t>(set * NUM_WAY + way));
}

uint32_t cand_unaware_s1_g04_06::compute_sig(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  uint32_t h = static_cast<uint32_t>((v >> 2) ^ (v >> 7) ^ (v >> 13) ^ (v >> 19));
  return h & ((1u << SIG_BITS) - 1u);
}

long cand_unaware_s1_g04_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto max_it = std::max_element(begin, end);
  int rrpv_update = maxRRPV - static_cast<int>(*max_it);
  if (rrpv_update != 0) {
    for (auto it = begin; it != end; ++it)
      *it = static_cast<uint8_t>(*it + rrpv_update);
  }

  // Among ways at maxRRPV, prefer evicting a non-reused one; else take the first max-RRPV one.
  long chosen = -1;
  long fallback = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (static_cast<int>(*std::next(begin, w)) == maxRRPV) {
      if (fallback < 0)
        fallback = w;
      if (!current_set[w].reused) {
        chosen = w;
        break;
      }
    }
  }
  if (chosen < 0)
    chosen = fallback;

  assert(chosen >= 0 && chosen < NUM_WAY);

  // Train SHCT using ground-truth reuse of the outgoing block before it is overwritten.
  uint8_t sig = get_sig(set, chosen);
  bool was_reused = current_set[chosen].reused;
  if (was_reused) {
    if (SHCT[sig] < SHCT_MAX)
      SHCT[sig] = static_cast<uint8_t>(SHCT[sig] + 1);
  } else {
    if (SHCT[sig] > 0)
      SHCT[sig] = static_cast<uint8_t>(SHCT[sig] - 1);
  }

  return chosen;
}

void cand_unaware_s1_g04_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_unaware_s1_g04_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  // Writebacks carry no useful PC information; insert at a fixed mid distance.
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_sig(set, way) = 0;
    return;
  }

  uint32_t sig = compute_sig(ip);
  get_sig(set, way) = static_cast<uint8_t>(sig);

  uint8_t conf = SHCT[sig];
  if (conf == 0) {
    // Strongly predicted dead: insert far so it is evicted quickly if unused.
    get_rrpv(set, way) = maxRRPV;
  } else if (conf >= SHCT_MAX - 1) {
    // Strongly predicted reused: insert hot.
    get_rrpv(set, way) = 0;
  } else {
    // Neutral default, like SRRIP.
    get_rrpv(set, way) = maxRRPV - 1;
  }
}
