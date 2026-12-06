#include "cand_unaware_s1_g02_02.h"

#include <algorithm>
#include <iterator>

uint16_t cand_unaware_s1_g02_02::make_sig(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  v ^= (v >> 13);
  v ^= (v >> 7);
  return static_cast<uint16_t>(v & SAMPLER_SIG_MASK);
}

uint16_t cand_unaware_s1_g02_02::make_tag(champsim::address addr)
{
  uint64_t v = addr.to<uint64_t>();
  return static_cast<uint16_t>(v & SAMPLER_TAG_MASK);
}

cand_unaware_s1_g02_02::cand_unaware_s1_g02_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV)),
      num_sampled_sets((NUM_SET + SAMPLE_SET_STRIDE - 1) / SAMPLE_SET_STRIDE),
      sampler(static_cast<std::size_t>(num_sampled_sets * NUM_WAY))
{
}

bool cand_unaware_s1_g02_02::use_tiebreak_for_set(long set) const
{
  if (is_leader_on(set))
    return true;
  if (is_leader_off(set))
    return false;
  // Follower sets: adopt whichever variant currently shows fewer misses.
  // psel was incremented on misses in ON leader sets and decremented on
  // misses in OFF leader sets; psel < mid means ON leader sets have fewer
  // accumulated misses, so ON is the better choice for followers.
  return psel < PSEL_MID;
}

long cand_unaware_s1_g02_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto base = static_cast<std::size_t>(set * NUM_WAY);

  // find current max RRPV in the set
  int max_rrpv = 0;
  for (long way = 0; way < NUM_WAY; ++way)
    max_rrpv = std::max(max_rrpv, static_cast<int>(rrpv[base + static_cast<std::size_t>(way)]));

  // age everyone so that the max reaches MAX_RRPV (standard SRRIP promotion)
  if (max_rrpv < MAX_RRPV) {
    int delta = MAX_RRPV - max_rrpv;
    for (long way = 0; way < NUM_WAY; ++way)
      rrpv[base + static_cast<std::size_t>(way)] =
          static_cast<uint8_t>(rrpv[base + static_cast<std::size_t>(way)] + delta);
  }

  bool tiebreak = use_tiebreak_for_set(set);

  // Among blocks tied at MAX_RRPV, optionally prefer to evict one that has
  // never been re-hit at the LLC (reused == false) over one that has
  // demonstrated reuse, since a confirmed hit is stronger evidence of
  // ongoing L2/L1 residency than SRRIP-aging position alone. Whether this
  // tie-break is applied for this set is decided by set-dueling (see
  // use_tiebreak_for_set), so sets/applications where it regresses fall
  // back automatically to plain SRRIP scan-order victim selection.
  long chosen = -1;
  if (tiebreak) {
    for (long way = 0; way < NUM_WAY; ++way) {
      if (rrpv[base + static_cast<std::size_t>(way)] == MAX_RRPV && !current_set[way].reused) {
        chosen = way;
        break;
      }
    }
  }
  if (chosen < 0) {
    for (long way = 0; way < NUM_WAY; ++way) {
      if (rrpv[base + static_cast<std::size_t>(way)] == MAX_RRPV) {
        chosen = way;
        break;
      }
    }
  }
  if (chosen < 0)
    chosen = 0;

  return chosen;
}

void cand_unaware_s1_g02_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)victim_addr;

  // Set-dueling feedback: track LLC misses separately for the fixed-ON and
  // fixed-OFF leader sets so follower sets can adopt whichever variant of
  // the reused-bit tie-break currently yields fewer misses.
  if (!hit) {
    if (is_leader_on(set)) {
      if (psel < PSEL_MAX)
        ++psel;
    } else if (is_leader_off(set)) {
      if (psel > 0)
        --psel;
    }
  }

  if (type == access_type::WRITE) {
    // writeback from L2: no useful PC, skip signature training
    if (hit) {
      auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
      rrpv[idx] = 0;
    }
    return;
  }

  if (is_sampled_set(set)) {
    long s_idx = sampled_set_index(set);
    auto s_begin = std::next(sampler.begin(), s_idx * NUM_WAY);
    auto s_end = std::next(s_begin, NUM_WAY);

    uint16_t tag = make_tag(full_addr);

    auto match = std::find_if(s_begin, s_end, [&](const cand_unaware_s1_g02_02_SamplerEntry& e) { return e.valid && e.tag == tag; });

    if (match != s_end) {
      // confirmed reuse of a tracked block: lower its dead-prediction confidence
      if (shct[match->sig] > 0)
        --shct[match->sig];
      match->used = true;

      uint8_t old_lru = match->lru;
      for (auto it = s_begin; it != s_end; ++it)
        if (it->lru < old_lru)
          ++it->lru;
      match->lru = 0;
    } else {
      // sampler miss: evict the sampler-LRU entry and train on it
      auto victim = std::max_element(s_begin, s_end, [](const auto& a, const auto& b) { return a.lru < b.lru; });

      if (victim->valid && !victim->used) {
        if (shct[victim->sig] < SHCT_MAX)
          ++shct[victim->sig];
      }

      uint8_t old_lru = victim->lru;
      for (auto it = s_begin; it != s_end; ++it)
        if (it != victim && it->lru < old_lru)
          ++it->lru;

      victim->valid = true;
      victim->used = false;
      victim->tag = tag;
      victim->sig = make_sig(ip);
      victim->lru = 0;
    }
  }

  if (hit) {
    auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
    rrpv[idx] = 0;
  }
}

void cand_unaware_s1_g02_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);

  if (type == access_type::WRITE) {
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV - 1);
    return;
  }

  // Binary SHIP insertion: default to MAX_RRPV-1, demote confidently-dead
  // signatures to MAX_RRPV so they are evicted first. (Kept binary rather
  // than graduated, since a 3-level scheme over-classified lines as dead
  // and regressed regular/streaming-but-reused traces.)
  uint16_t sig = make_sig(ip);
  uint8_t confidence = shct[sig];

  rrpv[idx] = static_cast<uint8_t>(MAX_RRPV - 1);
  if (confidence >= SHCT_MAX)
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV);
}
