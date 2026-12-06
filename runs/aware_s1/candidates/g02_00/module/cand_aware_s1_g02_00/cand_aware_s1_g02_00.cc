#include "cand_aware_s1_g02_00.h"

#include <algorithm>
#include <cassert>

cand_aware_s1_g02_00::cand_aware_s1_g02_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), MAX_RRPV),
      sig(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0),
      reprieve_used(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0),
      set_credit(static_cast<std::size_t>(cache->NUM_SET), CREDIT_INIT)
{
  shct.fill(1); // weakly biased towards "not reused" at cold start
}

uint8_t cand_aware_s1_g02_00::compute_sig(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13) ^ (v >> 19);
  return static_cast<uint8_t>(h & SIG_MASK);
}

long cand_aware_s1_g02_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  const long base = set * NUM_WAY;
  int queries_used = 0;
  bool protected_this_call = false;

  while (true) {
    for (long w = 0; w < NUM_WAY; ++w) {
      const std::size_t idx = static_cast<std::size_t>(base + w);
      if (rrpv[idx] == MAX_RRPV) {
        bool protect = false;

        bool eligible_for_query = (queries_used < MAX_QUERIES) && (set_credit[static_cast<std::size_t>(set)] >= CREDIT_THRESH) && (!reprieve_used[idx]);

        if (eligible_for_query) {
          champsim::address addr = current_set[w].address;
          ++queries_used;
          if (view.upper_resident(addr) && view.upper_rereferenced(addr)) {
            protect = true;
          }
        }

        if (protect) {
          // Give this block a one-time reprieve; it is still being actively used
          // upstream even though it looks dead to the LLC.
          rrpv[idx] = MAX_RRPV - 1;
          reprieve_used[idx] = 1;
          protected_this_call = true;
          continue; // keep scanning this pass for another eviction-eligible way
        }

        // Finalize eviction of this way. Train the SHIP counter on the real
        // observed reuse (LLC demand-hit) of the block being evicted.
        uint8_t s = sig[idx];
        if (current_set[w].reused) {
          if (shct[s] < SHCT_MAX)
            ++shct[s];
        } else {
          if (shct[s] > 0)
            --shct[s];
        }

        // Update the per-set reprieve-credit counter.
        auto& credit = set_credit[static_cast<std::size_t>(set)];
        if (reprieve_used[idx]) {
          // This exact block had previously been granted a reprieve but is
          // being evicted anyway: wasted protection, penalize.
          if (credit > 0)
            --credit;
          reprieve_used[idx] = 0;
        } else if (protected_this_call) {
          // We protected a different way earlier in this call and ended up
          // evicting this one instead: the reprieve succeeded in saving the
          // protected block. Reward.
          if (credit < CREDIT_MAX)
            ++credit;
        }

        return w;
      }
    }

    // No eligible victim this pass (all were protected or below max): age everyone and retry.
    for (long w = 0; w < NUM_WAY; ++w) {
      std::size_t idx = static_cast<std::size_t>(base + w);
      if (rrpv[idx] < MAX_RRPV)
        ++rrpv[idx];
    }
  }
}

void cand_aware_s1_g02_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  const std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  reprieve_used[idx] = 0;

  uint8_t s;
  if (type == access_type::WRITE) {
    s = 0; // writebacks have no useful PC; use a fixed bucket
    sig[idx] = s;
    rrpv[idx] = MAX_RRPV - 1;
    return;
  }

  s = compute_sig(ip);
  sig[idx] = s;

  uint8_t ctr = shct[s];
  uint8_t new_rrpv;
  if (ctr >= 5) {
    new_rrpv = 0;
  } else if (ctr >= 1) {
    new_rrpv = MAX_RRPV - 1;
  } else {
    new_rrpv = MAX_RRPV;
  }

  rrpv[idx] = new_rrpv;
}

void cand_aware_s1_g02_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  if (hit && type != access_type::WRITE) {
    rrpv[static_cast<std::size_t>(set * NUM_WAY + way)] = 0;
  }
}
