#include "cand_unaware_s1_g07_02.h"

#include <algorithm>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_unaware_s1_g07_02::cand_unaware_s1_g07_02(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      protect_cnt(static_cast<std::size_t>(NUM_SET * NUM_WAY), uint8_t{0}),
      pending_victim_reused(static_cast<std::size_t>(NUM_SET), uint8_t{0})
{
  sample_interval = std::max<long>(1, NUM_SET / SAMPLE_SETS);
  n_samples = std::max<long>(1, NUM_SET / sample_interval);
  sampler.assign(static_cast<std::size_t>(n_samples * NUM_WAY), cand_unaware_s1_g07_02_SampleEntry{});
}

int& cand_unaware_s1_g07_02::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }
uint8_t& cand_unaware_s1_g07_02::get_protect(long set, long way) { return protect_cnt.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

bool cand_unaware_s1_g07_02::is_tight_leader(long set) const { return (set % LEADER_SPACING) == 0; }
bool cand_unaware_s1_g07_02::is_loose_leader(long set) const { return (set % LEADER_SPACING) == (LEADER_SPACING / 2); }

uint8_t cand_unaware_s1_g07_02::get_cap(long set) const
{
  if (is_tight_leader(set))
    return PROTECT_CAP_TIGHT;
  if (is_loose_leader(set))
    return PROTECT_CAP_LOOSE;
  return (PSEL >= PSEL_MID) ? PROTECT_CAP_LOOSE : PROTECT_CAP_TIGHT;
}

// Train the PSEL set-dueling selector, weighting the strength of each
// leader-set miss by whether the *most recent* eviction observed in that
// set was of a "reused" block (tracked via pending_victim_reused, updated
// in find_victim). A tight-leader miss that follows the eviction of a
// reused block is strong evidence that the tight cap evicts would-be-
// reused data too early, so it pushes PSEL hard toward the loose cap. A
// loose-leader miss that follows the eviction of a *non*-reused block is
// strong evidence the loose cap is wasting protection grace on
// unproductive data, so it pushes PSEL hard toward the tight cap. The
// opposite (weaker-signal) cases move PSEL by only one step.
void cand_unaware_s1_g07_02::train_psel(long set, uint8_t hit)
{
  if (hit)
    return;

  bool reused_last_evict = pending_victim_reused[static_cast<std::size_t>(set)] != 0;

  if (is_tight_leader(set)) {
    int inc = reused_last_evict ? 2 : 1;
    PSEL = static_cast<uint16_t>(std::min<int>(PSEL_MAX, static_cast<int>(PSEL) + inc));
  } else if (is_loose_leader(set)) {
    int dec = reused_last_evict ? 1 : 2;
    PSEL = static_cast<uint16_t>(std::max<int>(0, static_cast<int>(PSEL) - dec));
  }
}

uint8_t cand_unaware_s1_g07_02::ship_sig(champsim::address ip) { return static_cast<uint8_t>(ip.to<uint64_t>() & SHCT_MASK); }

long cand_unaware_s1_g07_02::sample_row_for_set(long set) const
{
  if ((set % sample_interval) != 0)
    return -1;
  long row = set / sample_interval;
  if (row >= n_samples)
    return -1;
  return row;
}

// Tiny SHiP-lite sampler: only a handful of sets keep a small per-way
// table of (partial tag, signature, used, lru). On a sampled access that
// matches a resident tag, treat it as evidence of reuse and push the
// corresponding SHCT entry toward "likely reused" (decrement the
// dead-block counter). On a sampled access that misses the small table,
// evict the LRU entry; if it was never matched again before eviction,
// push its signature's SHCT entry toward "likely dead" (increment the
// counter).
void cand_unaware_s1_g07_02::sampler_train(long set, champsim::address full_addr, champsim::address ip)
{
  long row = sample_row_for_set(set);
  if (row < 0)
    return;

  auto base = static_cast<std::size_t>(row * NUM_WAY);
  auto row_begin = std::next(std::begin(sampler), static_cast<long>(base));
  auto row_end = std::next(row_begin, NUM_WAY);

  uint16_t tag = static_cast<uint16_t>(full_addr.to<uint64_t>() & SAMPLE_TAG_MASK);
  uint8_t sig = ship_sig(ip);

  auto match = std::find_if(row_begin, row_end, [tag](const cand_unaware_s1_g07_02_SampleEntry& e) { return e.valid && e.tag == tag; });

  if (match != row_end) {
    SHCT[match->sig] -= 1;
    match->used = true;
    match->lru = 0;
    for (auto it = row_begin; it != row_end; ++it)
      if (it != match && it->lru < SAMPLE_LRU_MAX)
        ++it->lru;
    return;
  }

  auto victim = std::max_element(row_begin, row_end, [](const cand_unaware_s1_g07_02_SampleEntry& a, const cand_unaware_s1_g07_02_SampleEntry& b) {
    if (a.valid != b.valid)
      return a.valid < b.valid; // prefer invalid entries first
    return a.lru < b.lru;
  });

  if (victim->valid && !victim->used)
    SHCT[victim->sig] += 1;

  victim->valid = true;
  victim->used = false;
  victim->tag = tag;
  victim->sig = sig;
  victim->lru = 0;
  for (auto it = row_begin; it != row_end; ++it)
    if (it != victim && it->valid && it->lru < SAMPLE_LRU_MAX)
      ++it->lru;
}

// find replacement victim
//
// Bounded-protection mechanism: a per-block grace counter is bounded by a
// per-set adaptive cap chosen via reuse-weighted DRRIP-style dueling.
// Whichever block is ultimately chosen as the victim has its "reused" bit
// recorded into a per-set tag (pending_victim_reused) that the PSEL
// training logic later consults to weight how strongly a subsequent miss
// in that set should move the selector.
long cand_unaware_s1_g07_02::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  auto rrpv_begin = std::next(std::begin(rrpv_values), set * NUM_WAY);
  auto protect_begin = std::next(std::begin(protect_cnt), set * NUM_WAY);
  const uint8_t cap = get_cap(set);

  // Bounded loop: guarantees termination while allowing a protected aging
  // sweep, a fallback unprotected sweep, and a final guaranteed-progress
  // sweep.
  for (int round = 0; round < 3; ++round) {
    long victim = -1;
    long any_at_max = -1;
    for (long w = 0; w < NUM_WAY; ++w) {
      int rrpv = *std::next(rrpv_begin, w);
      if (rrpv == maxRRPV) {
        if (any_at_max == -1)
          any_at_max = w;
        bool protected_block = current_set[w].reused && (*std::next(protect_begin, w) < cap);
        if (!protected_block) {
          victim = w;
          break;
        }
      }
    }
    if (victim != -1) {
      pending_victim_reused[static_cast<std::size_t>(set)] = current_set[victim].reused ? 1 : 0;
      return victim;
    }
    if (any_at_max != -1) {
      pending_victim_reused[static_cast<std::size_t>(set)] = current_set[any_at_max].reused ? 1 : 0;
      return any_at_max; // all maxRRPV candidates currently protected; must still evict one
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
      bool protected_block = current_set[w].reused && (*std::next(protect_begin, w) < cap);
      if (!protected_block) {
        *std::next(rrpv_begin, w) += delta;
        if (current_set[w].reused)
          *std::next(protect_begin, w) = 0; // just paid its exhaustion cost; start fresh
        progressed = true;
      } else {
        auto& pc = *std::next(protect_begin, w);
        if (pc < PROTECT_HARD_MAX)
          ++pc; // consume one unit of grace for this skip
      }
    }
    if (!progressed) {
      // Every block in the set is still within its protection grace: force
      // a sweep anyway and mark all as grace-exhausted so the next round
      // can make progress.
      for (long w = 0; w < NUM_WAY; ++w) {
        *std::next(rrpv_begin, w) += delta;
        *std::next(protect_begin, w) = PROTECT_HARD_MAX;
      }
    }
  }

  // Should not be reached, but guarantee a valid way is always returned.
  pending_victim_reused[static_cast<std::size_t>(set)] = current_set[0].reused ? 1 : 0;
  return 0;
}

// called on every cache hit and cache fill
void cand_unaware_s1_g07_02::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)triggering_cpu;
  (void)victim_addr;
  (void)type;

  // train the reuse-weighted set-dueling selector from the real hit/miss
  // outcome of this access (only leader sets actually move PSEL; follower
  // sets are inert)
  train_psel(set, hit);

  // tiny SHiP-lite sampler training (only active on a small number of
  // sampled sets; no-op elsewhere)
  sampler_train(set, full_addr, ip);

  if (hit) {
    get_rrpv(set, way) = 0;
    get_protect(set, way) = 0; // real hit refreshes full protection grace
  }
}

void cand_unaware_s1_g07_02::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)triggering_cpu;
  (void)full_addr;
  (void)victim_addr;

  get_protect(set, way) = 0;

  // handle writeback access
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    return;
  }

  // SHIP-lite prediction: SHCT is a small "dead-block" counter indexed by
  // a hash of the PC; a saturated counter predicts the block is unlikely
  // to be reused, so it is inserted at maxRRPV (evict soon). Otherwise a
  // mildly protected default is used.
  uint8_t sig = ship_sig(ip);

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[sig].is_max())
    get_rrpv(set, way) = maxRRPV;
}
