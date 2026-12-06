#include "cand_unaware_s1_g03_04.h"

#include <algorithm>
#include <cassert>

cand_unaware_s1_g03_04::cand_unaware_s1_g03_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY)
{
  OFFSET_BITS_ = static_cast<unsigned>(cache->OFFSET_BITS);

  rrpv.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(MAX_RRPV));
  inserted_dead.assign(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0);

  num_sampler_sets = (NUM_SET + SAMPLE_SET_STRIDE - 1) / SAMPLE_SET_STRIDE;
  sampler.assign(static_cast<std::size_t>(num_sampler_sets * NUM_WAY), cand_unaware_s1_g03_04_SamplerEntry{});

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

unsigned cand_unaware_s1_g03_04::get_signature(champsim::address ip) const
{
  uint64_t raw = ip.to<uint64_t>();
  return static_cast<unsigned>((raw >> 2) & (SHCT_SIZE - 1));
}

uint16_t cand_unaware_s1_g03_04::compute_partial_tag(champsim::address full_addr) const
{
  uint64_t raw = full_addr.to<uint64_t>();
  return static_cast<uint16_t>((raw >> OFFSET_BITS_) & 0xFFFFu);
}

bool cand_unaware_s1_g03_04::is_sampler_set(long set) const { return (set % SAMPLE_SET_STRIDE) == 0; }

long cand_unaware_s1_g03_04::sampler_set_index(long set) const { return set / SAMPLE_SET_STRIDE; }

void cand_unaware_s1_g03_04::sampler_touch(long s_base, long way_idx)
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

long cand_unaware_s1_g03_04::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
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

  long best_way = -1;
  int best_priority = 10;
  for (long w = 0; w < NUM_WAY; ++w) {
    if (rrpv[static_cast<std::size_t>(base + w)] != MAX_RRPV)
      continue;

    bool dead = inserted_dead[static_cast<std::size_t>(base + w)] != 0;
    bool reused = current_set[w].reused;

    int priority;
    if (dead && !reused)
      priority = 0;
    else if (!dead && !reused)
      priority = 1;
    else if (dead && reused)
      priority = 2;
    else
      priority = 3;

    if (priority < best_priority) {
      best_priority = priority;
      best_way = w;
      if (priority == 0)
        break; // can't do better than this
    }
  }

  if (best_way == -1) {
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv[static_cast<std::size_t>(base + w)] == MAX_RRPV) {
        best_way = w;
        break;
      }
    }
  }

  assert(best_way >= 0 && best_way < NUM_WAY);
  return best_way;
}

void cand_unaware_s1_g03_04::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address full_addr, champsim::address ip,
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
    rrpv[static_cast<std::size_t>(set * NUM_WAY + way)] = 0;
  }
}

void cand_unaware_s1_g03_04::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address ip,
                                               champsim::address /*victim_addr*/, access_type type)
{
  long idx = set * NUM_WAY + way;

  if (type == access_type::WRITE) {
    rrpv[static_cast<std::size_t>(idx)] = static_cast<uint8_t>(MAX_RRPV - 1);
    inserted_dead[static_cast<std::size_t>(idx)] = 0;
    return;
  }

  unsigned sig = get_signature(ip);
  uint8_t counter = SHCT[sig];

  if (counter >= SHCT_MAX) {
    rrpv[static_cast<std::size_t>(idx)] = static_cast<uint8_t>(MAX_RRPV);
    inserted_dead[static_cast<std::size_t>(idx)] = 1;
  } else if (counter == 0) {
    rrpv[static_cast<std::size_t>(idx)] = 0;
    inserted_dead[static_cast<std::size_t>(idx)] = 0;
  } else {
    rrpv[static_cast<std::size_t>(idx)] = static_cast<uint8_t>(MAX_RRPV - 1);
    inserted_dead[static_cast<std::size_t>(idx)] = 0;
  }
}

void cand_unaware_s1_g03_04::replacement_final_stats() {}
