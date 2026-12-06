#include "cand_unaware_s1_g01_07.h"

#include <algorithm>
#include <cassert>
#include <iterator>

cand_unaware_s1_g01_07::cand_unaware_s1_g01_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV)),
      sig(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(0))
{
  // Neutral-ish starting bias: not predicted dead, not strongly kept either.
  SHCT.fill(static_cast<uint8_t>(SHCT_MAX / 2 + 1));
}

uint8_t cand_unaware_s1_g01_07::get_signature(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13);
  return static_cast<uint8_t>(h & (SHCT_SIZE - 1));
}

long cand_unaware_s1_g01_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                   champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto begin = std::next(std::begin(rrpv), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim_it = std::max_element(begin, end);
  if (int inc = MAX_RRPV - static_cast<int>(*victim_it); inc != 0) {
    for (auto it = begin; it != end; ++it) {
      *it = static_cast<uint8_t>(*it + inc);
    }
  }

  long victim_way = std::distance(begin, victim_it);
  assert(victim_way >= 0 && victim_way < NUM_WAY);

  // Train the signature history counter using the outcome of the block being evicted.
  // `reused` is maintained by the cache core: true if this block saw a demand hit
  // in the LLC (directly or indirectly, since L1/L2 hits do not reach the LLC but
  // the inclusive hierarchy still forces this block to persist via back-invalidation
  // avoidance) since it was filled.
  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + victim_way);
  uint8_t s = sig[idx];
  if (current_set[victim_way].reused) {
    if (SHCT[s] < SHCT_MAX) {
      ++SHCT[s];
    }
  } else {
    if (SHCT[s] > 0) {
      --SHCT[s];
    }
  }

  return victim_way;
}

void cand_unaware_s1_g01_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  // Writeback hits (dirty data arriving from L2) do not indicate core-level reuse;
  // skip promoting them so we don't mistakenly treat a dirty line as hot.
  if (hit != 0 && access_type{type} != access_type::WRITE) {
    rrpv[idx] = 0;
  }
}

void cand_unaware_s1_g01_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  if (access_type{type} == access_type::WRITE) {
    // Writebacks from L2: these are not core demand accesses; keep them cheap to evict
    // so they don't displace demand-fetched, potentially reused lines.
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV);
    sig[idx] = 0;
    return;
  }

  uint8_t s = get_signature(ip);
  sig[idx] = s;
  uint8_t cnt = SHCT[s];

  if (cnt == 0) {
    // This PC's lines have historically died without reuse: insert far (evict soon).
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV);
  } else if (cnt >= static_cast<uint8_t>(SHCT_MAX - 1)) {
    // Strong history of reuse: insert near (protect it).
    rrpv[idx] = 0;
  } else {
    // Default SHiP insertion depth: mid-distance, giving it a chance to be reused
    // before being aged out, without immediately contending with hot lines.
    rrpv[idx] = static_cast<uint8_t>(MAX_RRPV - 1);
  }
}
