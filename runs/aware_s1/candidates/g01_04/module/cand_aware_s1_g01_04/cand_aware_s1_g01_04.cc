#include "cand_aware_s1_g01_04.h"

#include <cstdint>

cand_aware_s1_g01_04::cand_aware_s1_g01_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), view(cache)
{
  rrpv.assign(static_cast<std::size_t>(NUM_SET) * static_cast<std::size_t>(NUM_WAY), static_cast<uint8_t>(MAX_RRPV));
  sig.assign(static_cast<std::size_t>(NUM_SET) * static_cast<std::size_t>(NUM_WAY), static_cast<uint8_t>(0));
  shct.fill(1); // weak "not-reused" initial state
}

uint8_t cand_aware_s1_g01_04::hash_ip(champsim::address ip)
{
  uint64_t v = ip.to<uint64_t>();
  uint64_t h = (v >> 2) ^ (v >> 7) ^ (v >> 13) ^ (v >> 19);
  return static_cast<uint8_t>(h & (SIG_TABLE_SIZE - 1));
}

long cand_aware_s1_g01_04::find_victim(uint32_t /*triggering_cpu*/, uint64_t /*instr_id*/, long set, const champsim::cache_block* current_set,
                                    champsim::address /*ip*/, champsim::address /*full_addr*/, access_type /*type*/)
{
  int tries = 0;

  while (true) {
    long victim_way = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      if (rrpv_at(set, w) == MAX_RRPV) {
        victim_way = w;
        break;
      }
    }

    if (victim_way < 0) {
      // age everyone and retry
      for (long w = 0; w < NUM_WAY; ++w) {
        uint8_t& r = rrpv_at(set, w);
        if (r < MAX_RRPV) {
          ++r;
        }
      }
      continue;
    }

    // Candidate found. If the upper levels still hold it live, give it one
    // reprieve so we don't needlessly back-invalidate a block that is still
    // being hit in L1/L2 (and thus looks "dead" to the LLC-only RRPV logic).
    if (tries < MAX_RETRY) {
      champsim::address addr = current_set[victim_way].address;
      if (view.upper_resident(addr)) {
        rrpv_at(set, victim_way) = static_cast<uint8_t>(MAX_RRPV - 1);
        ++tries;
        continue;
      }
    }

    // Train the signature history counter table with the real outcome of
    // this block (hit at LLC since fill == "reused").
    uint8_t s = sig_at(set, victim_way);
    if (current_set[victim_way].reused) {
      if (shct[s] < SHCT_MAX) {
        ++shct[s];
      }
    } else {
      if (shct[s] > 0) {
        --shct[s];
      }
    }

    return victim_way;
  }
}

void cand_aware_s1_g01_04::update_replacement_state(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address /*ip*/,
                                                 champsim::address /*victim_addr*/, access_type /*type*/, uint8_t hit)
{
  if (hit != 0 && way < NUM_WAY) {
    rrpv_at(set, way) = 0;
  }
}

void cand_aware_s1_g01_04::replacement_cache_fill(uint32_t /*triggering_cpu*/, long set, long way, champsim::address /*full_addr*/, champsim::address ip,
                                               champsim::address /*victim_addr*/, access_type type)
{
  uint8_t s = hash_ip(ip);
  sig_at(set, way) = s;

  uint8_t new_rrpv;
  if (type == access_type::WRITE) {
    // Dirty writebacks from L2: moderate priority, not immediately dead,
    // but not worth protecting as strongly as demand-driven reuse.
    new_rrpv = static_cast<uint8_t>(MAX_RRPV - 1);
  } else {
    uint8_t cnt = shct[s];
    if (cnt >= SHCT_HOT_THRESH) {
      new_rrpv = 0; // predicted reused -> keep close
    } else if (cnt == 0) {
      new_rrpv = static_cast<uint8_t>(MAX_RRPV); // predicted dead -> evict soon
    } else {
      new_rrpv = static_cast<uint8_t>(MAX_RRPV - 1);
    }
  }

  rrpv_at(set, way) = new_rrpv;
}
