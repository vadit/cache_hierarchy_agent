#include "cand_unaware_s1_g07_06.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g07_06::cand_unaware_s1_g07_06(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      sampled_sets(std::max<long>(1, NUM_SET / SAMPLE_RATE)),
      sampler(static_cast<std::size_t>(sampled_sets) * static_cast<std::size_t>(NUM_WAY) * static_cast<std::size_t>(NUM_CPUS)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      protect_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      hot_bit(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0})
{
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_unaware_s1_g07_06::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g07_06::get_protect(long set, long way) { return protect_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g07_06::get_hot(long set, long way) { return hot_bit.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

// find replacement victim
//
// Combines Parent B's bounded aging-skip grace counter (protect_cnt) with
// Parent A's SHiP-confidence gating (hot_bit): the grace cap depends on the
// confidence of the signature that filled the block. Blocks inserted under
// a signature predicted "live" get the generous cap CAP_HOT; blocks
// inserted under a "dead-leaning" signature get the tight cap CAP_COLD, so
// an incidental one-off hit on such a block cannot make it linger
// indefinitely. Crucially, a cold block that is subsequently HIT in the
// LLC (real observed reuse) is promoted to hot in update_replacement_state,
// decoupling the grace cap from the single, possibly-noisy, fill-time SHCT
// prediction: a real hit outranks a sampled/aliased SHiP signal.
long cand_unaware_s1_g07_06::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                                   champsim::address full_addr, access_type type)
{
  auto rrpv_begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto protect_begin = std::next(std::begin(protect_cnt), set * NUM_WAY);
  auto hot_begin = std::next(std::begin(hot_bit), set * NUM_WAY);

  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(rrpv_begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        uint8_t cap = (*std::next(hot_begin, w)) ? CAP_HOT : CAP_COLD;
        bool protected_block = current_set[w].reused && (*std::next(protect_begin, w) < cap);
        if (!protected_block) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1)
      return victim;
    if (any_at_max != -1)
      return any_at_max; // all maxRRPV candidates currently protected; must still evict one

    // No block has reached maxRRPV yet: age the set.
    int cur_max = 0;
    for (long w = 0; w < NUM_WAY; ++w)
      cur_max = std::max(cur_max, *std::next(rrpv_begin, w));
    int delta = maxRRPV - cur_max;
    if (delta == 0)
      delta = 1;

    bool progressed = false;
    for (long w = 0; w < NUM_WAY; ++w) {
      uint8_t cap = (*std::next(hot_begin, w)) ? CAP_HOT : CAP_COLD;
      bool protected_block = current_set[w].reused && (*std::next(protect_begin, w) < cap);
      if (!protected_block) {
        *std::next(rrpv_begin, w) += delta;
        if (current_set[w].reused)
          *std::next(protect_begin, w) = 0; // paid its exhaustion cost; fresh start
        progressed = true;
      } else {
        auto& pc = *std::next(protect_begin, w);
        if (pc < cap)
          ++pc; // consume one unit of grace for this skip
      }
    }
    if (!progressed) {
      for (long w = 0; w < NUM_WAY; ++w) {
        *std::next(rrpv_begin, w) += delta;
        *std::next(protect_begin, w) = CAP_HOT; // force grace-exhausted for both caps next round
      }
    }
  }

  return 0; // guarantee a valid way is always returned
}

// called on every cache hit and cache fill
void cand_unaware_s1_g07_06::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                                champsim::address victim_addr, access_type type, uint8_t hit)
{
  // Approximate SHCT training via a small shadow-tag sampler on a subset of
  // sets. Trains the SHCT entry of the PC that originally inserted a
  // sampler slot: decrement (toward "predicted live") on a sampler hit,
  // increment (toward "predicted dead") when a never-reused slot is
  // evicted from the sampler.
  if ((set % SAMPLE_RATE) == 0) {
    long s_idx = set / SAMPLE_RATE;
    std::size_t base = (static_cast<std::size_t>(triggering_cpu) * static_cast<std::size_t>(sampled_sets) + static_cast<std::size_t>(s_idx))
                        * static_cast<std::size_t>(NUM_WAY);
    auto s_set_begin = std::next(std::begin(sampler), static_cast<std::ptrdiff_t>(base));
    auto s_set_end = std::next(s_set_begin, NUM_WAY);

    uint16_t addr_tag = static_cast<uint16_t>(full_addr.to<uint64_t>());

    auto match = std::find_if(s_set_begin, s_set_end, [&](const SamplerEntry& e) { return e.valid && e.tag == addr_tag; });

    if (match != s_set_end) {
      auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
      SHCT[triggering_cpu][SHCT_idx] -= 1;
      match->used = true;
    } else {
      match = std::min_element(s_set_begin, s_set_end, [](const SamplerEntry& a, const SamplerEntry& b) { return a.last_used < b.last_used; });

      if (!match->used) {
        auto SHCT_idx = static_cast<std::size_t>(match->ip_tag) % SHCT_PRIME;
        SHCT[triggering_cpu][SHCT_idx] += 1;
      }

      match->valid = true;
      match->tag = addr_tag;
      match->ip_tag = static_cast<uint16_t>(ip.to<uint64_t>());
      match->used = false;
    }

    match->last_used = static_cast<uint8_t>(access_count & 0xFFu);
    ++access_count;
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    get_protect(set, way) = 0; // a real hit fully refreshes protection grace

    // Reuse-counter override: a block that was inserted under the tight
    // ("dead-leaning") cap but now shows real, observed reuse in the LLC is
    // strong direct evidence that outweighs the original, possibly stale
    // or aliased, fill-time SHCT prediction. Promote it to the generous
    // cap permanently so it is not prematurely evicted by a mis-trained
    // signature (the pathology seen on mcf/cactusADM/roms_s/milc).
    if (!get_hot(set, way))
      get_hot(set, way) = 1;
  }
}

void cand_unaware_s1_g07_06::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                              champsim::address victim_addr, access_type type)
{
  get_protect(set, way) = 0;

  // handle writeback access: no useful PC signature available
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_hot(set, way) = 0;
    return;
  }

  uint16_t ip_tag = static_cast<uint16_t>(ip.to<uint64_t>());
  auto SHCT_idx = static_cast<std::size_t>(ip_tag) % SHCT_PRIME;
  bool predicted_dead = SHCT[triggering_cpu][SHCT_idx].is_max();

  get_rrpv(set, way) = predicted_dead ? maxRRPV : (maxRRPV - 1);
  get_hot(set, way) = predicted_dead ? 0 : 1; // only "predicted live" signatures earn the generous grace cap initially
}
