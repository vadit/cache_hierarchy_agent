#include "cand_aware_s1_g02_03.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

cand_aware_s1_g02_03::cand_aware_s1_g02_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), static_cast<uint8_t>(maxRRPV)),
      reprieved_flag(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      sampler(SAMPLER_ENTRIES)
{
  SHCT.resize(NUM_CPUS);
  for (auto& table : SHCT)
    table.fill(0);
  sampler_fifo_ptr.fill(0);
}

uint8_t& cand_aware_s1_g02_03::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g02_03::get_reprieved(long set, long way) { return reprieved_flag.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

long cand_aware_s1_g02_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it = static_cast<uint8_t>(*it + rrpv_update);

  assert(begin <= victim);
  assert(victim < end);
  long victim_way = std::distance(begin, victim);

  // Cross-level protection: an LLC-dead-looking block may still be hammered by the
  // L2/L1, which never shows up as an LLC hit. We query upper residency and
  // re-reference (bounded to at most two queries per eviction) and, if active,
  // give a reprieve -- but only ONCE per residency. If this block already consumed
  // its one reprieve (flag set) and is back at max-RRPV without having scored a real
  // LLC hit in between, it is a streaming/strided pattern that merely looks "active"
  // upstream; we evict it now instead of protecting it again.
  const auto& cand = current_set[victim_way];
  if (cand.valid && !get_reprieved(set, victim_way) && view.upper_resident(cand.address) && view.upper_rereferenced(cand.address)) {
    get_reprieved(set, victim_way) = 1;
    *victim = static_cast<uint8_t>(maxRRPV - 1);
    auto victim2 = std::max_element(begin, end);
    if (*victim2 == maxRRPV)
      victim_way = std::distance(begin, victim2);
    // otherwise no other candidate is at maxRRPV; fall back to the demoted original
  }

  return victim_way;
}

void cand_aware_s1_g02_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)way;
  (void)victim_addr;
  (void)type;

  // --- SHIP-lite sampler training (fixed-size, independent of NUM_SET) ---
  auto sampler_set = static_cast<std::size_t>(set) % SAMPLER_SETS;
  auto base = sampler_set * SAMPLER_WAYS;

  uint16_t tag_part = static_cast<uint16_t>(full_addr.to<uint64_t>() & 0xFFFFULL);
  uint16_t ip_sig = static_cast<uint16_t>(ip.to<uint64_t>() & (SHCT_SIZE - 1));

  auto cpu = (triggering_cpu < SHCT.size()) ? triggering_cpu : 0;

  long match = -1;
  for (std::size_t w = 0; w < SAMPLER_WAYS; ++w) {
    auto& e = sampler[base + w];
    if (e.valid && e.tag == tag_part) {
      match = static_cast<long>(w);
      break;
    }
  }

  if (match >= 0) {
    auto& e = sampler[base + static_cast<std::size_t>(match)];
    if (SHCT[cpu][e.ip_sig] < SHCT_MAX)
      SHCT[cpu][e.ip_sig] += 1;
    e.used = true;
  } else {
    auto w = sampler_fifo_ptr[sampler_set];
    sampler_fifo_ptr[sampler_set] = static_cast<uint8_t>((w + 1) % SAMPLER_WAYS);

    auto& victim_entry = sampler[base + w];
    if (victim_entry.valid && !victim_entry.used && SHCT[cpu][victim_entry.ip_sig] > 0)
      SHCT[cpu][victim_entry.ip_sig] -= 1;

    victim_entry.valid = true;
    victim_entry.used = false;
    victim_entry.tag = tag_part;
    victim_entry.ip_sig = ip_sig;
  }

  // --- RRIP state update ---
  if (hit) {
    get_rrpv(set, way) = 0;
    // a genuine LLC hit is strong evidence of real reuse; re-arm the
    // upper-level-reprieve protection for the next time this line ages out.
    get_reprieved(set, way) = 0;
  }
}

void cand_aware_s1_g02_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // fresh residency: clear reprieve flag
  get_reprieved(set, way) = 0;

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = static_cast<uint8_t>(maxRRPV - 1);
    return;
  }

  auto cpu = (triggering_cpu < SHCT.size()) ? triggering_cpu : 0;
  uint16_t ip_sig = static_cast<uint16_t>(ip.to<uint64_t>() & (SHCT_SIZE - 1));

  get_rrpv(set, way) = static_cast<uint8_t>(maxRRPV - 1);
  if (SHCT[cpu][ip_sig] == SHCT_MAX)
    get_rrpv(set, way) = static_cast<uint8_t>(maxRRPV);
}
