#include "cand_aware_s1_g06_04.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g06_04::cand_aware_s1_g06_04(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      doa_state(static_cast<std::size_t>(NUM_SET * NUM_WAY), DOA_LIVE),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS), view(cache)
{
  SHCT.resize(NUM_CPUS);
  for (auto& table : SHCT)
    table.fill(0);
}

int& cand_aware_s1_g06_04::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t cand_aware_s1_g06_04::get_doa(long set, long way) { return doa_state.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

void cand_aware_s1_g06_04::set_doa(long set, long way, uint8_t v) { doa_state.at(static_cast<std::size_t>(set * NUM_WAY + way)) = v; }

// find replacement victim
long cand_aware_s1_g06_04::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  // look for the maxRRPV line
  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim = std::max_element(begin, end);
  if (auto rrpv_update = maxRRPV - *victim; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  long way = std::distance(begin, victim);

  // Inclusion-aware protection, gated by SHiP confidence: confirmed-dead
  // blocks (SHCT saturated) are never rescued, so streaming traces are not
  // hurt. Borderline blocks (SHCT one step short of saturation) get exactly
  // one reprieve and are then permanently marked dead, preventing endless
  // rescue of lines the upper levels merely touch lightly without real
  // reuse. Fully live blocks keep the parent's unconditional reprieve.
  uint8_t state = get_doa(set, way);
  if (state != DOA_DEAD) {
    champsim::address victim_block_addr = current_set[way].address;
    if (view.upper_resident(victim_block_addr) && view.upper_rereferenced(victim_block_addr)) {
      *victim = 0; // reset priority, as if it had just been hit
      auto victim2 = std::max_element(begin, end);
      way = std::distance(begin, victim2);

      if (state == DOA_BORDERLINE)
        set_doa(set, way, DOA_DEAD);
    }
  }

  assert(way >= 0 && way < NUM_WAY);
  return way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g06_04::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // update sampler
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + champsim::msl::get_num_samples(NUM_SET) * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    // check hit
    auto match = std::find_if(s_set_begin, s_set_end, [addr = full_addr, shamt = sampler_tag_bits](auto x) {
      return x.valid && x.address.slice_upper(shamt) == addr.slice_upper(shamt);
    });
    if (match != s_set_end) {
      auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
      if (SHCT[triggering_cpu][SHCT_idx] > 0)
        SHCT[triggering_cpu][SHCT_idx]--;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
        if (SHCT[triggering_cpu][SHCT_idx] < SHCT_MAX)
          SHCT[triggering_cpu][SHCT_idx]++;
      }

      match->valid = true;
      match->address = full_addr;
      match->ip = ip;
      match->used = false;
    }

    // update LRU state
    match->last_used = access_count++;
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_aware_s1_g06_04::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    set_doa(set, way, DOA_LIVE);
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
  uint8_t counter = SHCT[triggering_cpu][SHCT_idx];

  uint8_t state;
  int insert_rrpv;
  if (counter == SHCT_MAX) {
    // confidently predicted dead: insert at max RRPV, never reprieve
    state = DOA_DEAD;
    insert_rrpv = maxRRPV;
  } else if (counter == SHCT_MAX - 1) {
    // ambiguous: treat like dead for insertion, but allow exactly one
    // cross-level reprieve before it is permanently marked dead
    state = DOA_BORDERLINE;
    insert_rrpv = maxRRPV;
  } else {
    // confidently predicted live
    state = DOA_LIVE;
    insert_rrpv = maxRRPV - 1;
  }

  get_rrpv(set, way) = insert_rrpv;
  set_doa(set, way, state);
}
