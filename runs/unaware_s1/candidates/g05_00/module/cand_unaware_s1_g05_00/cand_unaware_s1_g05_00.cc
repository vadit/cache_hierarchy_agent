#include "cand_unaware_s1_g05_00.h"

#include <algorithm>
#include <iterator>

uint16_t cand_unaware_s1_g05_00::make_sig(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  v ^= (v >> 13);
  v ^= (v >> 7);
  return static_cast<uint16_t>(v & SAMPLER_SIG_MASK);
}

uint16_t cand_unaware_s1_g05_00::make_tag(champsim::address addr)
{
  uint64_t v = addr.to<uint64_t>();
  return static_cast<uint16_t>(v & SAMPLER_TAG_MASK);
}

cand_unaware_s1_g05_00::cand_unaware_s1_g05_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV)),
      skip_budget(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(0)),
      num_sampled_sets((NUM_SET + SAMPLE_SET_STRIDE - 1) / SAMPLE_SET_STRIDE),
      sampler(static_cast<std::size_t>(num_sampled_sets * NUM_WAY))
{
}

long cand_unaware_s1_g05_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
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

  // Bulk-age the set so that the max reaches MAX_RRPV in one step (standard
  // optimization: avoids repeated single-increment aging across many
  // misses). Blocks that have demonstrated reuse (hardware `reused` bit)
  // and still have aging-skip budget left get a reduced, single-step aging
  // increment instead of the full delta, protecting them a bit longer.
  // Each time this protection is used it consumes one unit of the block's
  // bounded skip budget, so a block that is reused once long ago but never
  // again cannot camp in the set indefinitely -- after SKIP_LIMIT protected
  // rounds it ages exactly like any other block. The budget is re-armed on
  // every confirmed hit (see update_replacement_state), so genuinely hot
  // blocks keep being protected round after round.
  if (max_rrpv < MAX_RRPV) {
    int delta = MAX_RRPV - max_rrpv;
    for (long way = 0; way < NUM_WAY; ++way) {
      auto idx = base + static_cast<std::size_t>(way);
      if (current_set[way].reused && skip_budget[idx] > 0) {
        int reduced = std::min(static_cast<int>(rrpv[idx]) + 1, MAX_RRPV - 1);
        rrpv[idx] = static_cast<uint8_t>(reduced);
        --skip_budget[idx];
      } else {
        int aged = std::min(static_cast<int>(rrpv[idx]) + delta, MAX_RRPV);
        rrpv[idx] = static_cast<uint8_t>(aged);
      }
    }
  }

  // Among blocks tied at MAX_RRPV, prefer to evict one that has never been
  // re-hit at the LLC (reused == false) over one that has demonstrated
  // reuse, since a confirmed hit is stronger evidence of ongoing L2/L1
  // residency than SRRIP-aging position alone.
  long chosen = -1;
  for (long way = 0; way < NUM_WAY; ++way) {
    if (rrpv[base + static_cast<std::size_t>(way)] == MAX_RRPV && !current_set[way].reused) {
      chosen = way;
      break;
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

void cand_unaware_s1_g05_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)victim_addr;

  if (type == access_type::WRITE) {
    // writeback from L2: no useful PC, skip signature training
    if (hit) {
      auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
      rrpv[idx] = 0;
      skip_budget[idx] = SKIP_MAX < SKIP_LIMIT ? SKIP_MAX : static_cast<uint8_t>(SKIP_LIMIT);
    }
    return;
  }

  if (is_sampled_set(set)) {
    long s_idx = sampled_set_index(set);
    auto s_begin = std::next(sampler.begin(), s_idx * NUM_WAY);
    auto s_end = std::next(s_begin, NUM_WAY);

    uint16_t tag = make_tag(full_addr);

    auto match = std::find_if(s_begin, s_end, [&](const cand_unaware_s1_g05_00_SamplerEntry& e) { return e.valid && e.tag == tag; });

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
    // Re-arm the bounded aging-skip budget: every confirmed demand hit
    // earns the block a fresh (small, bounded) amount of protection from
    // the next rounds of bulk aging. Without further hits, this budget
    // drains and the block ages like any other, preventing indefinite
    // camping by stale-but-once-reused blocks.
    skip_budget[idx] = static_cast<uint8_t>(SKIP_LIMIT);
  }
}

void cand_unaware_s1_g05_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
  skip_budget[idx] = 0; // no protection earned yet on a fresh fill

  if (type == access_type::WRITE) {
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV - 1);
    return;
  }

  // Binary SHIP insertion: default to MAX_RRPV-1, demote confidently-dead
  // signatures to MAX_RRPV so they are evicted first.
  uint16_t sig = make_sig(ip);
  uint8_t confidence = shct[sig];

  rrpv[idx] = static_cast<uint8_t>(MAX_RRPV - 1);
  if (confidence >= SHCT_MAX)
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV);
}
