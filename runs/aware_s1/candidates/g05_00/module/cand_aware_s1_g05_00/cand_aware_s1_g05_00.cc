#include "cand_aware_s1_g05_00.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g05_00::cand_aware_s1_g05_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sample_rate(std::max<long>(1, NUM_SET / SAMPLE_SETS)),
      sampler(static_cast<std::size_t>(SAMPLE_SETS) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      sampler_ptr(static_cast<std::size_t>(SAMPLE_SETS) * NUM_CPUS, 0),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      ship_live(static_cast<std::size_t>(NUM_SET * NUM_WAY), true),
      sampler_tag_bits(cache->OFFSET_BITS), view(cache), PSEL(PSEL_MID)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g05_00::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_aware_s1_g05_00::is_protect_leader(long set) const { return (set % LEADER_INTERVAL) == PROTECT_OFFSET; }
bool cand_aware_s1_g05_00::is_noprotect_leader(long set) const { return (set % LEADER_INTERVAL) == NOPROTECT_OFFSET; }

// find replacement victim
long cand_aware_s1_g05_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto end = std::next(begin, NUM_WAY);

  auto victim_it = std::max_element(begin, end);
  long victim_way = std::distance(begin, victim_it);

  bool protect_leader = is_protect_leader(set);
  bool noprotect_leader = is_noprotect_leader(set);
  bool use_protect = protect_leader || (!noprotect_leader && PSEL < PSEL_MID);
  bool measure = protect_leader || noprotect_leader;
  bool back_invalidation = false;

  if (use_protect) {
    bool live = ship_live.at(static_cast<std::size_t>(set * NUM_WAY + victim_way));

    bool resident = false;
    bool rereferenced = false;
    if (live) {
      champsim::address cand_addr = current_set[victim_way].address;
      resident = view.upper_resident(cand_addr);
      rereferenced = resident && view.upper_rereferenced(cand_addr);
    }

    if (live && resident && rereferenced) {
      // spare it: treat like a hit, pick the next-best candidate instead
      *victim_it = 0;
      victim_it = std::max_element(begin, end);
      victim_way = std::distance(begin, victim_it);

      if (measure) {
        champsim::address cand_addr2 = current_set[victim_way].address;
        back_invalidation = view.upper_resident(cand_addr2);
      }
    } else {
      // not sparing: reuse the residency bit we already have if we queried it
      if (measure) {
        back_invalidation = live ? resident : view.upper_resident(current_set[victim_way].address);
      }
    }
  } else if (measure) {
    back_invalidation = view.upper_resident(current_set[victim_way].address);
  }

  // Train the duel selector only from leader-set outcomes.
  if (protect_leader && back_invalidation) {
    PSEL = std::min(PSEL + 1, PSEL_MAX);
  }
  if (noprotect_leader && back_invalidation) {
    PSEL = std::max(PSEL - 1, 0);
  }

  if (auto rrpv_update = maxRRPV - *victim_it; rrpv_update != 0)
    for (auto it = begin; it != end; ++it)
      *it += rrpv_update;

  assert(begin <= victim_it);
  assert(victim_it < end);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g05_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;
  (void)victim_addr;
  (void)type;

  // update sampler: only sample one set out of every `sample_rate` sets
  if ((set % sample_rate) == 0) {
    auto s_idx = set / sample_rate;
    auto s_set_begin = std::next(std::begin(sampler), s_idx * NUM_WAY + SAMPLE_SETS * NUM_WAY * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    uint64_t tag = full_addr.slice_upper(sampler_tag_bits).to<uint64_t>();

    auto match = std::find_if(s_set_begin, s_set_end, [tag](const SAMPLER_class& x) { return x.valid && x.tag == tag; });

    if (match != s_set_end) {
      // hit: this signature produced reuse -> reduce its "dead" score
      SHCT[triggering_cpu][match->sig] -= 1;
      match->used = true;
    } else {
      auto ptr_idx = static_cast<std::size_t>(s_idx + SAMPLE_SETS * triggering_cpu);
      auto& ptr = sampler_ptr[ptr_idx];
      auto victim_it = std::next(s_set_begin, ptr);
      ptr = static_cast<uint8_t>((ptr + 1) % NUM_WAY);

      if (victim_it->valid && !victim_it->used) {
        SHCT[triggering_cpu][victim_it->sig] += 1;
      }

      victim_it->valid = true;
      victim_it->tag = tag;
      victim_it->sig = static_cast<uint16_t>(ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME);
      victim_it->used = false;
    }
  }

  if (hit)
    get_rrpv(set, way) = 0;
}

void cand_aware_s1_g05_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  auto idx = static_cast<std::size_t>(set * NUM_WAY + way);

  // handle writeback access: no PC-based signature available, default to
  // "live" so the protection path behaves as it always has for writebacks.
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    ship_live.at(idx) = true;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  bool predicted_dead = SHCT[triggering_cpu][SHCT_idx].is_max();

  get_rrpv(set, way) = maxRRPV - 1;
  if (predicted_dead)
    get_rrpv(set, way) = maxRRPV;

  // Remember whether this fill's PC signature predicts future reuse; this
  // gates the (expensive) cross-level protection check at eviction time so
  // we never spend an upper-level query or a reprieve on a block whose own
  // fill-time signature already said it was likely dead-on-arrival.
  ship_live.at(idx) = !predicted_dead;
}
