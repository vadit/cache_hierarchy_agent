#include "cand_unaware_s1_g05_07.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g05_07::cand_unaware_s1_g05_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY)
{
  OFFSET_BITS_ = static_cast<unsigned>(cache->OFFSET_BITS);

  rrpv.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV));
  stale_count.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0);

  num_sampler_sets = (NUM_SET + SAMPLE_SET_STRIDE - 1) / SAMPLE_SET_STRIDE;
  sampler.assign(static_cast<std::size_t>(num_sampler_sets * NUM_WAY), cand_unaware_s1_g05_07_SamplerEntry{});

  for (long s = 0; s < num_sampler_sets; ++s) {
    for (long w = 0; w < NUM_WAY; ++w) {
      auto& e = sampler[static_cast<std::size_t>(s * NUM_WAY + w)];
      e.valid = false;
      e.used = false;
      e.lru = static_cast<uint8_t>(w);
    }
  }

  SHCT.assign(SHCT_SIZE, 0);
}

unsigned cand_unaware_s1_g05_07::get_signature(champsim::address ip) const
{
  uint64_t raw = ip.to<uint64_t>();
  return static_cast<unsigned>((raw >> 2) & (SHCT_SIZE - 1));
}

uint16_t cand_unaware_s1_g05_07::compute_partial_tag(champsim::address full_addr) const
{
  uint64_t raw = full_addr.to<uint64_t>();
  return static_cast<uint16_t>((raw >> OFFSET_BITS_) & 0xFFFFu);
}

bool cand_unaware_s1_g05_07::is_sampler_set(long set) const { return (set % SAMPLE_SET_STRIDE) == 0; }

long cand_unaware_s1_g05_07::sampler_set_index(long set) const { return set / SAMPLE_SET_STRIDE; }

void cand_unaware_s1_g05_07::sampler_touch(long s_base, long way_idx)
{
  uint8_t r = sampler[static_cast<std::size_t>(s_base + way_idx)].lru;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (w == way_idx)
      continue;
    auto& e = sampler[static_cast<std::size_t>(s_base + w)];
    if (e.lru < r)
      e.lru++;
  }
  sampler[static_cast<std::size_t>(s_base + way_idx)].lru = 0;
}

long cand_unaware_s1_g05_07::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
                                    champsim::address /*ip*/, champsim::address /*full_addr*/, access_type /*type*/)
{
  long base = set * NUM_WAY;

  int max_val = 0;
  for (long w = 0; w < NUM_WAY; ++w)
    max_val = std::max(max_val, static_cast<int>(rrpv[static_cast<std::size_t>(base + w)]));

  if (max_val < MAX_RRPV) {
    int diff = MAX_RRPV - max_val;
    for (long w = 0; w < NUM_WAY; ++w) {
      int nv = static_cast<int>(rrpv[static_cast<std::size_t>(base + w)]) + diff;
      rrpv[static_cast<std::size_t>(base + w)] = static_cast<uint8_t>(std::min(nv, MAX_RRPV));
    }
  }

  // Pass 1: prefer a non-protected (non-reused, or stale-expired) victim among RRPV==MAX
  long best_way = -1;
  for (long w = 0; w < NUM_WAY; ++w) {
    std::size_t idx = static_cast<std::size_t>(base + w);
    if (rrpv[idx] != MAX_RRPV)
      continue;

    bool protected_block = current_set[w].reused && (stale_count[idx] < STALE_CAP);
    if (!protected_block) {
      best_way = w;
      break;
    }
  }

  if (best_way == -1) {
    // All RRPV==MAX candidates are currently reused-protected: bump their stale counters
    // (bounded protection) so they eventually lose protection and become evictable.
    for (long w = 0; w < NUM_WAY; ++w) {
      std::size_t idx = static_cast<std::size_t>(base + w);
      if (rrpv[idx] != MAX_RRPV)
        continue;
      if (stale_count[idx] < STALE_CAP)
        stale_count[idx]++;
    }

    // Re-scan: pick one whose protection has now expired.
    for (long w = 0; w < NUM_WAY; ++w) {
      std::size_t idx = static_cast<std::size_t>(base + w);
      if (rrpv[idx] == MAX_RRPV && stale_count[idx] >= STALE_CAP) {
        best_way = w;
        break;
      }
    }

    // Fallback: just take the first RRPV==MAX way (must return a valid way).
    if (best_way == -1) {
      for (long w = 0; w < NUM_WAY; ++w) {
        if (rrpv[static_cast<std::size_t>(base + w)] == MAX_RRPV) {
          best_way = w;
          break;
        }
      }
    }
  }

  assert(best_way >= 0 && best_way < NUM_WAY);
  return best_way;
}

void cand_unaware_s1_g05_07::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address /*victim_addr*/, access_type type, uint8_t hit)
{
  // SHIP sampler training: skip writebacks (ip == 0, not meaningful PC signatures)
  if (type != access_type::WRITE && is_sampler_set(set)) {
    long s_idx = sampler_set_index(set);
    long s_base = s_idx * NUM_WAY;
    uint16_t tag = compute_partial_tag(full_addr);

    long match = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      auto& e = sampler[static_cast<std::size_t>(s_base + w)];
      if (e.valid && e.partial_tag == tag) {
        match = w;
        break;
      }
    }

    if (match != -1) {
      auto& e = sampler[static_cast<std::size_t>(s_base + match)];
      unsigned sig = e.signature;
      if (SHCT[sig] > 0)
        SHCT[sig]--;
      e.used = true;
      sampler_touch(s_base, match);
    } else {
      // allocate: find LRU victim within sampler set
      long victim_w = 0;
      uint8_t worst = 0;
      for (long w = 0; w < NUM_WAY; ++w) {
        uint8_t r = sampler[static_cast<std::size_t>(s_base + w)].lru;
        if (r >= worst) {
          worst = r;
          victim_w = w;
        }
      }

      auto& v = sampler[static_cast<std::size_t>(s_base + victim_w)];
      if (v.valid && !v.used) {
        if (SHCT[v.signature] < SHCT_MAX)
          SHCT[v.signature]++;
      }

      unsigned sig = get_signature(ip);
      v.valid = true;
      v.used = false;
      v.partial_tag = tag;
      v.signature = static_cast<uint16_t>(sig);
      sampler_touch(s_base, victim_w);
    }
  }

  if (hit) {
    std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);
    rrpv[idx] = 0;
    // Fresh demand hit renews this block's protection window.
    stale_count[idx] = 0;
  }
}

void cand_unaware_s1_g05_07::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address ip,
                                               champsim::address /*victim_addr*/, access_type type)
{
  long idx = set * NUM_WAY + way;
  stale_count[static_cast<std::size_t>(idx)] = 0;

  if (type == access_type::WRITE) {
    rrpv[static_cast<std::size_t>(idx)] = static_cast<uint8_t>(MAX_RRPV - 1);
    return;
  }

  unsigned sig = get_signature(ip);
  uint8_t counter = SHCT[sig];

  if (counter >= SHCT_MAX) {
    rrpv[static_cast<std::size_t>(idx)] = static_cast<uint8_t>(MAX_RRPV);
  } else if (counter == 0) {
    rrpv[static_cast<std::size_t>(idx)] = 0;
  } else {
    rrpv[static_cast<std::size_t>(idx)] = static_cast<uint8_t>(MAX_RRPV - 1);
  }
}

void cand_unaware_s1_g05_07::replacement_final_stats() {}
