#include "cand_aware_s1_g03_03.h"

#include <algorithm>
#include <cassert>
#include <iterator>

cand_aware_s1_g03_03::cand_aware_s1_g03_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      sig_(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      view(cache)
{
  // SHCT counters default-initialize to 0 (predict "not yet known" == treated as dead
  // until trained; this is deliberately conservative for cold-start correctness).
}

std::size_t cand_aware_s1_g03_03::sig_hash(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  // drop a couple of low bits (instruction alignment) before hashing into the table
  return static_cast<std::size_t>((v >> 2) & (SIG_SIZE - 1));
}

long cand_aware_s1_g03_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto begin = std::next(std::begin(rrpv_), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  // standard SRRIP victim search with aging
  auto victim_it = std::max_element(begin, end);
  if (auto diff = maxRRPV - *victim_it; diff != 0) {
    for (auto it = begin; it != end; ++it)
      *it = static_cast<uint8_t>(*it + diff);
  }
  long way = std::distance(begin, victim_it);

  // Inclusion-aware second chance, but gated by the SHiP prediction itself:
  // only bother querying the upper levels (and only grant a reprieve) when
  // this candidate's own PC signature predicts it is likely to be reused.
  // This avoids rescuing blocks that are genuinely dead (streaming/thrashing
  // traces), and it also avoids wasting upper-level queries on them.
  std::size_t cand_sig = sig_.at(idx(set, way));
  if (SHCT.at(cand_sig).value() >= PROTECT_THRESHOLD) {
    champsim::address cand_addr = current_set[way].address;
    if (view.upper_resident(cand_addr) && view.upper_rereferenced(cand_addr)) {
      *victim_it = 0; // reprieve: treat as freshly hit
      auto victim_it2 = std::max_element(begin, end);
      way = std::distance(begin, victim_it2);
    }
  }

  // Train the predictor using the block actually chosen for eviction, based
  // on whether the LLC itself ever saw a demand hit on it.
  std::size_t evict_sig = sig_.at(idx(set, way));
  if (current_set[way].reused) {
    if (!SHCT.at(evict_sig).is_max())
      SHCT.at(evict_sig) += 1;
  } else {
    if (SHCT.at(evict_sig).value() > 0)
      SHCT.at(evict_sig) -= 1;
  }

  assert(way >= 0 && way < NUM_WAY);
  return way;
}

void cand_aware_s1_g03_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit)
    rrpv_.at(idx(set, way)) = 0;
}

void cand_aware_s1_g03_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  std::size_t s = sig_hash(ip);
  sig_.at(idx(set, way)) = static_cast<uint8_t>(s);

  // Writebacks from L2 carry no useful PC; insert at a moderate depth.
  if (access_type{type} == access_type::WRITE) {
    rrpv_.at(idx(set, way)) = maxRRPV - 1;
    return;
  }

  // SHiP-lite insertion depth: predicted-reused signatures get a fresh
  // (near-MRU) RRPV; predicted-dead signatures are inserted at the deepest
  // RRPV so they are quickly evicted without polluting the set.
  if (SHCT.at(s).value() >= PROTECT_THRESHOLD)
    rrpv_.at(idx(set, way)) = 0;
  else
    rrpv_.at(idx(set, way)) = maxRRPV;
}

void cand_aware_s1_g03_03::replacement_final_stats() {}
