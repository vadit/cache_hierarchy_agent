#include "cand_aware_s1_g07_05.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_aware_s1_g07_05::cand_aware_s1_g07_05(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      doa_state(static_cast<std::size_t>(NUM_SET * NUM_WAY), DOA_LIVE),
      reprieved(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_credit(static_cast<std::size_t>(NUM_SET), 0),
      SHCT(SHCT_SIZE, 0)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  num_sample_sets = std::max<long>(1, NUM_SET / static_cast<long>(SAMPLE_RATE));
  sampler.resize(static_cast<std::size_t>(num_sample_sets * NUM_WAY));
}

std::size_t cand_aware_s1_g07_05::compute_ship_idx(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v ^ (v >> 14) ^ (v >> 28));
  return static_cast<std::size_t>(h & (SHCT_SIZE - 1));
}

uint16_t cand_aware_s1_g07_05::compute_addr_tag(champsim::address addr)
{
  uint64_t v = addr.to<uint64_t>() >> 6; // drop block offset bits
  return static_cast<uint16_t>(v & 0xFFFu);
}

int cand_aware_s1_g07_05::clamp_credit(int v) const { return std::max(CREDIT_MIN, std::min(CREDIT_MAX, v)); }

long cand_aware_s1_g07_05::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto set_begin = set * NUM_WAY;

  // SRRIP aging: bring the maximum RRPV up to maxRRPV
  int max_rrpv = -1;
  for (long w = 0; w < NUM_WAY; ++w)
    max_rrpv = std::max(max_rrpv, static_cast<int>(rrpv_values[static_cast<std::size_t>(set_begin + w)]));
  if (max_rrpv < maxRRPV) {
    int inc = maxRRPV - max_rrpv;
    for (long w = 0; w < NUM_WAY; ++w)
      rrpv_values[static_cast<std::size_t>(set_begin + w)] = static_cast<int8_t>(rrpv_values[static_cast<std::size_t>(set_begin + w)] + inc);
  }

  std::array<bool, MAX_WAYS_SUPPORTED> excluded{};
  long victim_way = -1;

  for (int attempt = 0; attempt <= MAX_PROTECT_CHECKS; ++attempt) {
    int best = -1;
    long best_way = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (excluded[static_cast<std::size_t>(w)])
        continue;
      int r = rrpv_values[static_cast<std::size_t>(set_begin + w)];
      if (r > best) {
        best = r;
        best_way = w;
      }
    }
    victim_way = best_way;

    if (attempt == MAX_PROTECT_CHECKS)
      break; // forced final eviction, no further query

    auto idx = static_cast<std::size_t>(set_begin + victim_way);
    uint8_t state = doa_state[idx];

    if (state == DOA_DEAD)
      break; // confirmed dead: evict without spending a query

    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (!(resident && rereferenced))
      break; // not protected upstream: evict

    bool grant = false;
    if (state == DOA_LIVE) {
      grant = true; // unconditional, as in Parent B
    } else if (state == DOA_BORDERLINE) {
      grant = true; // first (guaranteed) chance
      doa_state[idx] = DOA_BORDERLINE2;
    } else { // DOA_BORDERLINE2
      if (set_credit[static_cast<std::size_t>(set)] > CREDIT_THRESHOLD) {
        grant = true; // localized history says reprieves pay off here
        doa_state[idx] = DOA_DEAD; // this was the last possible chance
      }
    }

    if (!grant)
      break; // evict now

    rrpv_values[idx] = 0; // treat as if freshly hit
    reprieved[idx] = 1;
    excluded[static_cast<std::size_t>(victim_way)] = true;
    // continue loop to find a different victim
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);

  auto victim_idx = static_cast<std::size_t>(set_begin + victim_way);
  if (reprieved[victim_idx]) {
    // This block was reprieved earlier but is being evicted now without a
    // genuine LLC hit in between: the reprieve was wasted. Penalize this
    // set's localized credit so future borderline-2nd-chance reprieves in
    // THIS set are throttled, without affecting other sets/traces.
    set_credit[static_cast<std::size_t>(set)] = static_cast<int8_t>(clamp_credit(set_credit[static_cast<std::size_t>(set)] - 1));
    reprieved[victim_idx] = 0;
  }

  return victim_way;
}

void cand_aware_s1_g07_05::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)victim_addr;

  ++access_ts; // wraps naturally at 256

  // SHiP-lite training via sampler (skip writebacks: ip==0, not meaningful)
  if (access_type{type} != access_type::WRITE && (set % static_cast<long>(SAMPLE_RATE)) == 0) {
    long s_idx = set / static_cast<long>(SAMPLE_RATE);
    auto s_begin = std::next(std::begin(sampler), s_idx * NUM_WAY);
    auto s_end = std::next(s_begin, NUM_WAY);

    uint16_t addr_tag = compute_addr_tag(full_addr);
    std::size_t ship_idx = compute_ship_idx(ip);

    auto match = std::find_if(s_begin, s_end, [&](const SamplerEntry& e) { return e.valid && e.addr_tag == addr_tag; });

    if (match != s_end) {
      if (SHCT[match->ship_idx] > 0)
        --SHCT[match->ship_idx];
      match->used = true;
      match->ship_idx = static_cast<uint16_t>(ship_idx);
      match->last_used = access_ts;
    } else {
      auto lru = std::max_element(s_begin, s_end, [&](const SamplerEntry& a, const SamplerEntry& b) {
        uint8_t da = static_cast<uint8_t>(access_ts - a.last_used);
        uint8_t db = static_cast<uint8_t>(access_ts - b.last_used);
        return da < db;
      });

      if (lru->valid && !lru->used) {
        if (SHCT[lru->ship_idx] < SHCT_MAX)
          ++SHCT[lru->ship_idx];
      }

      lru->valid = true;
      lru->used = false;
      lru->addr_tag = addr_tag;
      lru->ship_idx = static_cast<uint16_t>(ship_idx);
      lru->last_used = access_ts;
    }
  }

  if (hit) {
    auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
    if (reprieved[idx]) {
      // reprieve paid off: reward this set's localized credit
      set_credit[static_cast<std::size_t>(set)] = static_cast<int8_t>(clamp_credit(set_credit[static_cast<std::size_t>(set)] + 1));
      reprieved[idx] = 0;
    }
    rrpv_values[idx] = 0;
  }
}

void cand_aware_s1_g07_05::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);
  reprieved[idx] = 0;

  if (access_type{type} == access_type::WRITE) {
    rrpv_values[idx] = maxRRPV - 1;
    doa_state[idx] = DOA_LIVE;
    return;
  }

  std::size_t ship_idx = compute_ship_idx(ip);
  uint8_t counter = SHCT[ship_idx];

  uint8_t state;
  int insert_rrpv;
  if (counter == SHCT_MAX) {
    state = DOA_DEAD;
    insert_rrpv = maxRRPV;
  } else if (counter == SHCT_MAX - 1) {
    state = DOA_BORDERLINE;
    insert_rrpv = maxRRPV;
  } else {
    state = DOA_LIVE;
    insert_rrpv = maxRRPV - 1;
  }

  (void)triggering_cpu;
  rrpv_values[idx] = static_cast<int8_t>(insert_rrpv);
  doa_state[idx] = state;
}
