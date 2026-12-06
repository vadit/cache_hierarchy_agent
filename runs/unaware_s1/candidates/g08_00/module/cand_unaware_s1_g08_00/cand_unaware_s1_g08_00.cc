#include "cand_unaware_s1_g08_00.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g08_00::cand_unaware_s1_g08_00(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(NUM_WAY)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      grace_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g08_00::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g08_00::get_grace(long set, long way) { return grace_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_unaware_s1_g08_00::is_tight_leader(long set) const { return (set % LEADER_SPACING) == 0; }
bool cand_unaware_s1_g08_00::is_loose_leader(long set) const { return (set % LEADER_SPACING) == (LEADER_SPACING / 2); }

// Sticky hysteresis follower-cap decision, unchanged from parent: follower
// sets only flip their cap when PSEL moves decisively past one of the two
// outer thresholds, avoiding flip-flopping near the midpoint.
uint8_t cand_unaware_s1_g08_00::get_cap(long set)
{
  if (is_tight_leader(set))
    return PROTECT_CAP_TIGHT;
  if (is_loose_leader(set))
    return PROTECT_CAP_LOOSE;

  if (PSEL >= PSEL_HIGH)
    follower_cap = PROTECT_CAP_LOOSE;
  else if (PSEL <= PSEL_LOW)
    follower_cap = PROTECT_CAP_TIGHT;
  // else: keep whatever follower_cap currently is (hysteresis dead-zone)

  return follower_cap;
}

void cand_unaware_s1_g08_00::train_psel(long set, uint8_t hit)
{
  if (is_tight_leader(set)) {
    if (!hit && PSEL < PSEL_MAX)
      ++PSEL;
  } else if (is_loose_leader(set)) {
    if (!hit && PSEL > 0)
      --PSEL;
  }
}

// find replacement victim
//
// Grace-credit model: a reused block's protection is no longer reset to
// "full cap" on every hit. Instead each hit adds one unit of credit
// (clamped at the set's dueling-selected cap), and each time the block is
// skipped as protected during victim search / RRIP aging it spends one
// unit. A block must earn repeated reuse to accumulate strong protection;
// a single incidental hit only buys it one skip.
long cand_unaware_s1_g08_00::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto rrpv_begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto grace_begin = std::next(std::begin(grace_cnt), set * NUM_WAY);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(rrpv_begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        bool protected_block = current_set[w].reused && (*std::next(grace_begin, w) > 0);
        if (!protected_block) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1)
      return victim;
    if (any_at_max != -1) {
      // All maxRRPV candidates are currently protected; forced to evict
      // one anyway, but the others that remain in the set still pay the
      // cost of having been (again) skipped this round.
      for (long w = 0; w < NUM_WAY; ++w) {
        if (*std::next(rrpv_begin, w) == maxRRPV && w != any_at_max) {
          auto& g = *std::next(grace_begin, w);
          if (g > 0)
            --g;
        }
      }
      return any_at_max;
    }

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(rrpv_begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1; // safety: force progress if something unexpected happened

    bool progressed = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      bool protected_block = current_set[w].reused && (*std::next(grace_begin, w) > 0);
      if (!protected_block) {
        *std::next(rrpv_begin, w) += delta;
        progressed = true;
      } else {
        auto& g = *std::next(grace_begin, w);
        if (g > 0)
          --g; // spend one unit of accumulated reuse-credit for this skip
      }
    }
    if (!progressed) {
      // Every block in the set is still within its protection credit: force
      // a sweep anyway and drain all credit so the next round can make
      // progress.
      for (long w = 0; w < NUM_WAY; ++w) {
        *std::next(rrpv_begin, w) += delta;
        *std::next(grace_begin, w) = 0;
      }
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g08_00::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  using namespace champsim::data::data_literals;

  // train the set-dueling selector from the real hit/miss outcome of this
  // access (only leader sets actually move PSEL; follower sets are inert)
  train_psel(set, hit);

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
      SHCT[triggering_cpu][SHCT_idx] -= 1;

      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](auto x, auto y) { return x.last_used < y.last_used; });

      if (!match->used) {
        auto SHCT_idx = match->ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->address = full_addr;
      match->ip = ip;
      match->used = false;
    }

    // update LRU state
    match->last_used = access_count++;
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    // accumulate one unit of reuse-credit, clamped by the set's current
    // dueling-selected cap (tight sets cap out quickly at 1; loose sets
    // allow up to 3, but still require multiple real hits to reach it)
    uint8_t cap = get_cap(set);
    auto& g = get_grace(set, way);
    if (g < cap)
      ++g;
  }
}

void cand_unaware_s1_g08_00::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  get_grace(set, way) = 0;

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;
}
