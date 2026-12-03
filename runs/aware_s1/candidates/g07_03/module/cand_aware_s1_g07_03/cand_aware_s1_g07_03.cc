#include "cand_aware_s1_g07_03.h"

#include <algorithm>
#include <cassert>

cand_aware_s1_g07_03::cand_aware_s1_g07_03(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_(static_cast<std::size_t>(NUM_SET * NUM_WAY), MAX_RRPV),
      sig_(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      shct_(static_cast<std::size_t>(SHIP_TABLE_SIZE), SHCT_INIT)
{
}

long cand_aware_s1_g07_03::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                    champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  const std::size_t base = static_cast<std::size_t>(set * NUM_WAY);

  while (true) {
    for (long way = 0; way < NUM_WAY; ++way) {
      std::size_t idx = base + static_cast<std::size_t>(way);
      if (rrpv_[idx] == MAX_RRPV) {
        // Train the SHCT based on whether this block was reused while resident.
        uint8_t s = sig_[idx];
        bool reused = current_set[way].reused;
        if (reused) {
          if (shct_[s] < SHCT_MAX)
            shct_[s]++;
        } else {
          if (shct_[s] > 0)
            shct_[s]--;
        }
        return way;
      }
    }
    // No block at MAX_RRPV yet: age everyone and retry.
    for (long way = 0; way < NUM_WAY; ++way) {
      std::size_t idx = base + static_cast<std::size_t>(way);
      if (rrpv_[idx] < MAX_RRPV)
        rrpv_[idx]++;
    }
  }
}

void cand_aware_s1_g07_03::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                 champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)ip;
  (void)victim_addr;

  if (way >= NUM_WAY)
    return; // miss indicator, nothing to update here (training happens on fill)

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  if (hit && access_type{type} != access_type::WRITE) {
    // Demand/prefetch hit: promote strongly.
    rrpv_[idx] = 0;
  }
}

void cand_aware_s1_g07_03::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                               champsim::address victim_addr, access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  std::size_t idx = static_cast<std::size_t>(set * NUM_WAY + way);

  uint32_t s = get_sig(ip);
  uint8_t cnt = shct_[s];

  uint8_t ins_rrpv;
  if (access_type{type} == access_type::WRITE) {
    // Writebacks from L2: neutral, SRRIP-standard long insertion.
    ins_rrpv = static_cast<uint8_t>(MAX_RRPV - 1);
  } else if (cnt >= 5) {
    ins_rrpv = 0; // predicted hot: keep around
  } else if (cnt == 0) {
    ins_rrpv = MAX_RRPV; // predicted cold: evict soon
  } else {
    ins_rrpv = static_cast<uint8_t>(MAX_RRPV - 1); // default SRRIP long insertion
  }

  rrpv_[idx] = ins_rrpv;
  sig_[idx] = static_cast<uint8_t>(s);
}
