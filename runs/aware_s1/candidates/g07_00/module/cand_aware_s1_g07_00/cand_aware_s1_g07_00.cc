#include "cand_aware_s1_g07_00.h"
#include <algorithm>

cand_aware_s1_g07_00::cand_aware_s1_g07_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv(static_cast<std::size_t>(cache->NUM_SET) * static_cast<std::size_t>(cache->NUM_WAY), RRPV_MAX),
      view(cache)
{
}

long cand_aware_s1_g07_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                   champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  std::size_t base = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY);

  for (;;) {
    long fallback_way = -1;
    long chosen_way = -1;

    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] == RRPV_MAX) {
        if (fallback_way < 0) {
          fallback_way = w;
        }
        // Query the upper levels for this candidate; stop as soon as we find
        // a "cold" block (not resident, or resident but not rereferenced).
        champsim::address cand_addr = current_set[w].address;
        bool resident = view.upper_resident(cand_addr);
        bool hot = resident && view.upper_rereferenced(cand_addr);
        if (!hot) {
          chosen_way = w;
          break;
        }
      }
    }

    if (chosen_way >= 0) {
      return chosen_way;
    }
    if (fallback_way >= 0) {
      // all tied candidates look "hot" upstream; evict the first one anyway
      return fallback_way;
    }

    // no block at RRPV_MAX yet: age everyone and retry
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[base + static_cast<std::size_t>(w)] < RRPV_MAX) {
        ++rrpv[base + static_cast<std::size_t>(w)];
      }
    }
  }
}

void cand_aware_s1_g07_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;
  (void)type;

  if (hit != 0 && way >= 0 && way < NUM_WAY) {
    std::size_t idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);
    rrpv[idx] = 0;
  }
  // On a miss (way == NUM_WAY) there is no state to index yet; insertion is
  // handled in replacement_cache_fill.
}

void cand_aware_s1_g07_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  std::size_t idx = static_cast<std::size_t>(set) * static_cast<std::size_t>(NUM_WAY) + static_cast<std::size_t>(way);
  rrpv[idx] = (type == access_type::PREFETCH) ? RRPV_INSERT_PREFETCH : RRPV_INSERT;
}

void cand_aware_s1_g07_00::replacement_final_stats()
{
}
