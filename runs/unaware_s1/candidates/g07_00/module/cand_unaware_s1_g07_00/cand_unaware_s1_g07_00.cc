#include "cand_unaware_s1_g07_00.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g07_00::cand_unaware_s1_g07_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), OFFSET_BITS(static_cast<long>(cache->OFFSET_BITS))
{
  sample_interval = std::max<long>(1, NUM_SET / SAMPLE_SET_TARGET);
  num_sample_sets = std::max<long>(1, NUM_SET / sample_interval);

  rrpv.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV));
  protect_cnt.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(0));
  sampler.assign(static_cast<std::size_t>(num_sample_sets * NUM_WAY), cand_unaware_s1_g07_00_sampler_entry{});
  SHCT.fill(0);
}

long cand_unaware_s1_g07_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                                    champsim::address ip, champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)current_set;
  (void)ip;
  (void)full_addr;
  (void)type;

  long base = set * NUM_WAY;

  int max_val = -1;
  for (long w = 0; w < NUM_WAY; ++w)
    max_val = std::max(max_val, static_cast<int>(rrpv[static_cast<std::size_t>(base + w)]));

  long victim = -1;
  // Prefer an unprotected block among those tied at the max RRPV.
  for (long w = 0; w < NUM_WAY; ++w) {
    if (static_cast<int>(rrpv[static_cast<std::size_t>(base + w)]) == max_val && protect_cnt[static_cast<std::size_t>(base + w)] == 0) {
      victim = w;
      break;
    }
  }
  if (victim < 0) {
    // All tied blocks are protected; fall back to the first at max RRPV.
    for (long w = 0; w < NUM_WAY; ++w) {
      if (static_cast<int>(rrpv[static_cast<std::size_t>(base + w)]) == max_val) {
        victim = w;
        break;
      }
    }
  }

  // Spend one unit of protection credit from every tied block that was spared this round.
  for (long w = 0; w < NUM_WAY; ++w) {
    if (w != victim && static_cast<int>(rrpv[static_cast<std::size_t>(base + w)]) == max_val) {
      if (protect_cnt[static_cast<std::size_t>(base + w)] > 0)
        protect_cnt[static_cast<std::size_t>(base + w)]--;
    }
  }

  int rrpv_update = MAX_RRPV - max_val;
  if (rrpv_update != 0) {
    for (long w = 0; w < NUM_WAY; ++w)
      rrpv[static_cast<std::size_t>(base + w)] = static_cast<uint8_t>(rrpv[static_cast<std::size_t>(base + w)] + rrpv_update);
  }

  assert(victim >= 0 && victim < NUM_WAY);
  return victim;
}

void cand_unaware_s1_g07_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)victim_addr;
  (void)type;

  // Lightweight SHiP sampler training on a subset of sets.
  if ((set % sample_interval) == 0) {
    long sample_idx = set / sample_interval;
    if (sample_idx < num_sample_sets) {
      long base = sample_idx * NUM_WAY;
      uint16_t tag = make_tag(full_addr);

      long match = -1;
      for (long w = 0; w < NUM_WAY; ++w) {
        auto& e = sampler[static_cast<std::size_t>(base + w)];
        if (e.valid && e.tag == tag) {
          match = w;
          break;
        }
      }

      if (match >= 0) {
        auto& e = sampler[static_cast<std::size_t>(base + match)];
        if (SHCT[e.sig] > 0)
          SHCT[e.sig]--;
        e.used = true;
        e.lru = 0;
        for (long w = 0; w < NUM_WAY; ++w) {
          if (w != match) {
            auto& o = sampler[static_cast<std::size_t>(base + w)];
            if (o.lru < SAMPLER_LRU_MAX)
              o.lru++;
          }
        }
      } else {
        long victim_w = 0;
        uint8_t best = 0;
        for (long w = 0; w < NUM_WAY; ++w) {
          auto& e = sampler[static_cast<std::size_t>(base + w)];
          if (!e.valid) {
            victim_w = w;
            best = SAMPLER_LRU_MAX + 1;
            break;
          }
          if (e.lru >= best) {
            best = e.lru;
            victim_w = w;
          }
        }
        auto& e = sampler[static_cast<std::size_t>(base + victim_w)];
        if (e.valid && !e.used) {
          if (SHCT[e.sig] < SHCT_MAX)
            SHCT[e.sig]++;
        }
        e.valid = true;
        e.used = false;
        e.tag = tag;
        e.sig = static_cast<uint16_t>(hash_ip(ip));
        e.lru = 0;
        for (long w = 0; w < NUM_WAY; ++w) {
          if (w != victim_w) {
            auto& o = sampler[static_cast<std::size_t>(base + w)];
            if (o.lru < SAMPLER_LRU_MAX)
              o.lru++;
          }
        }
      }
    }
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    get_protect(set, way) = PROTECT_MAX;
  }
}

void cand_unaware_s1_g07_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = static_cast<uint8_t>(MAX_RRPV - 1);
    get_protect(set, way) = 0;
    return;
  }

  unsigned sig = hash_ip(ip);
  if (SHCT[sig] >= SHCT_MAX)
    get_rrpv(set, way) = static_cast<uint8_t>(MAX_RRPV);
  else
    get_rrpv(set, way) = static_cast<uint8_t>(MAX_RRPV - 1);

  get_protect(set, way) = 0;
}

void cand_unaware_s1_g07_00::replacement_final_stats() {}
