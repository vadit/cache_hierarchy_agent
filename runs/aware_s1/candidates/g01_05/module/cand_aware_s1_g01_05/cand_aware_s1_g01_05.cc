#include "cand_aware_s1_g01_05.h"

#include <algorithm>
#include <cassert>

cand_aware_s1_g01_05::cand_aware_s1_g01_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), MAX_RRPV),
      sig(static_cast<std::size_t>(cache->NUM_SET * cache->NUM_WAY), 0)
{
  shct.fill(1); // weakly biased towards "not reused" at cold start
}

uint8_t cand_aware_s1_g01_05::compute_sig(champsim::address ip) const
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13);
  return static_cast<uint8_t>(h & SIG_MASK);
}

long cand_aware_s1_g01_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  const long base = set * NUM_WAY;
  int queries_used = 0;

  while (true) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[static_cast<std::size_t>(base + w)] == MAX_RRPV) {
        bool protect = false;

        if (queries_used < MAX_UPPER_QUERIES) {
          champsim::address addr = current_set[w].address;
          if (view.upper_resident(addr)) {
            ++queries_used;
            if (view.upper_rereferenced(addr)) {
              protect = true;
            }
          } else {
            ++queries_used;
          }
        }

        if (protect) {
          // Give this block a reprieve: it's still being actively used upstream.
          rrpv[static_cast<std::size_t>(base + w)] = MAX_RRPV - 1;
          continue;
        }

        // Train the signature counter table based on whether this block was reused.
        uint8_t s = sig[static_cast<std::size_t>(base + w)];
        if (current_set[w].reused) {
          if (shct[s] < SHCT_MAX)
            ++shct[s];
        } else {
          if (shct[s] > 0)
            --shct[s];
        }

        return w;
      }
    }

    // No eligible victim this pass: age everyone and retry.
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[static_cast<std::size_t>(base + w)] < MAX_RRPV)
        ++rrpv[static_cast<std::size_t>(base + w)];
    }
  }
}

void cand_aware_s1_g01_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  const std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  uint8_t s;
  if (type == access_type::WRITE) {
    s = 0; // writebacks have no useful PC; use a fixed bucket
  } else {
    s = compute_sig(ip);
  }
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

void cand_aware_s1_g01_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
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
