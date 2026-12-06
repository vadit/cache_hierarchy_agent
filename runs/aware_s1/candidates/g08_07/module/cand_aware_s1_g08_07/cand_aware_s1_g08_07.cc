#include "cand_aware_s1_g08_07.h"

#include <algorithm>
#include <array>
#include <cassert>

#include "champsim.h"

// initialize replacement state
cand_aware_s1_g08_07::cand_aware_s1_g08_07(CACHE* cache)
    : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY), SAMPLER_WAYS(std::max<long>(1, NUM_WAY / 2)), view(cache),
      sampler(champsim::msl::get_num_samples(NUM_SET) * NUM_CPUS * static_cast<std::size_t>(SAMPLER_WAYS)),
      rrpv_values(static_cast<std::size_t>(NUM_SET * NUM_WAY), maxRRPV),
      reprieve_budget(static_cast<std::size_t>(NUM_SET * NUM_WAY), 0),
      set_categorizer(champsim::msl::get_sample_rate(NUM_SET)),
      sampler_tag_bits(cache->OFFSET_BITS)
{
  assert(NUM_WAY <= MAX_WAYS_SUPPORTED);
  std::generate_n(std::back_inserter(SHCT), NUM_CPUS, []() -> typename decltype(SHCT)::value_type { return {}; });
}

int& cand_aware_s1_g08_07::get_rrpv(long set, long way) { return rrpv_values.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

uint8_t& cand_aware_s1_g08_07::get_reprieve_budget(long set, long way) { return reprieve_budget.at(static_cast<std::size_t>(set * NUM_WAY + way)); }

int cand_aware_s1_g08_07::get_set_type(long set) const
{
  long m = set % LEADER_STRIDE;
  if (m == LEADER_A_OFFSET)
    return 0;
  if (m == LEADER_B_OFFSET)
    return 1;
  return 2;
}

// Conservative mapping (parent's original): aggressively cuts budget as the
// SHCT confidence of "dead on arrival" rises.
int cand_aware_s1_g08_07::compute_budget_A(int counter_val)
{
  int budget = BUDGET_MAX - (counter_val / 2);
  if (budget < 0)
    budget = 0;
  if (budget > BUDGET_MAX)
    budget = BUDGET_MAX;
  return budget;
}

// Generous mapping: gives mid/high-confidence-dead counters more residual
// budget, intended for traces (omnetpp, wrf) where the SHCT signal is
// noisier and genuinely-reused blocks get misclassified as dead.
int cand_aware_s1_g08_07::compute_budget_B(int counter_val)
{
  int budget = BUDGET_MAX - (counter_val / 3);
  if (budget < 0)
    budget = 0;
  if (budget > BUDGET_MAX)
    budget = BUDGET_MAX;
  return budget;
}

// find replacement victim
long cand_aware_s1_g08_07::find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set, champsim::address ip,
                       champsim::address full_addr, access_type type)
{
  (void)triggering_cpu;
  (void)instr_id;
  (void)ip;
  (void)full_addr;
  (void)type;

  auto set_begin = set * NUM_WAY;

  // Standard SRRIP aging: bring the maximum RRPV up to maxRRPV
  int max_rrpv = -1;
  for (long w = 0; w < NUM_WAY; ++w)
    max_rrpv = std::max(max_rrpv, rrpv_values[static_cast<std::size_t>(set_begin + w)]);
  if (max_rrpv < maxRRPV) {
    int inc = maxRRPV - max_rrpv;
    for (long w = 0; w < NUM_WAY; ++w)
      rrpv_values[static_cast<std::size_t>(set_begin + w)] += inc;
  }

  std::array<bool, MAX_WAYS_SUPPORTED> excluded{};

  long victim_way = -1;
  for (int attempt = 0; attempt <= MAX_PROTECT_CHECKS; ++attempt) {
    // find the highest-RRPV way among the non-excluded candidates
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
      break; // final attempt: force eviction, no further query

    // If this block's reprieve budget is exhausted (or it was predicted
    // dead-on-arrival at fill time and never had any budget), do not query
    // the upper levels at all: evict it now.
    if (get_reprieve_budget(set, victim_way) == 0) {
      break;
    }

    // Inclusion-aware second look: is the upper-level hierarchy still
    // actively using this block even though it shows no LLC-level reuse?
    champsim::address cand_addr = current_set[victim_way].address;
    bool resident = view.upper_resident(cand_addr);
    bool rereferenced = resident && view.upper_rereferenced(cand_addr);

    if (resident && rereferenced) {
      // Give it another reprieve instead of evicting: it still ages out
      // later if upper-level interest fades or the budget is exhausted.
      rrpv_values[static_cast<std::size_t>(set_begin + victim_way)] = maxRRPV - 1;
      get_reprieve_budget(set, victim_way) -= 1;
      excluded[static_cast<std::size_t>(victim_way)] = true;
      continue;
    }

    break; // not protected, evict this one
  }

  assert(victim_way >= 0 && victim_way < NUM_WAY);
  return victim_way;
}

// called on every cache hit and cache fill
void cand_aware_s1_g08_07::update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                    champsim::address victim_addr, access_type type, uint8_t hit)
{
  (void)victim_addr;
  using namespace champsim::data::data_literals;

  // update sampler (reduced associativity: SAMPLER_WAYS entries per sampled set)
  if (set_categorizer.get_sample_category(set) == 0) {
    auto s_idx = set / champsim::msl::get_sample_rate(NUM_SET);
    auto s_set_begin =
        std::next(std::begin(sampler), s_idx * SAMPLER_WAYS + champsim::msl::get_num_samples(NUM_SET) * SAMPLER_WAYS * triggering_cpu);
    auto s_set_end = std::next(s_set_begin, SAMPLER_WAYS);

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

  // Set-dueling feedback: on a genuine demand miss in a leader set, nudge
  // PSEL toward whichever mapping (A or B) is NOT the leader's own mapping,
  // i.e. toward the mapping with fewer leader-set misses overall.
  if (!hit && (access_type{type} == access_type::LOAD || access_type{type} == access_type::RFO)) {
    int set_type = get_set_type(set);
    if (set_type == 0) {
      psel = std::min(PSEL_MAX, psel + 1);
    } else if (set_type == 1) {
      psel = std::max(0, psel - 1);
    }
  }

  if (hit) {
    get_rrpv(set, way) = 0;
    // A genuine LLC demand hit proves this block is truly useful: grant it
    // the maximum future reprieve budget so it can again be protected if it
    // later becomes a borderline candidate.
    get_reprieve_budget(set, way) = static_cast<uint8_t>(BUDGET_MAX);
  }
}

void cand_aware_s1_g08_07::replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip, champsim::address victim_addr,
                                  access_type type)
{
  (void)full_addr;
  (void)victim_addr;

  // handle writeback access: no SHiP IP signal available, grant a neutral budget
  if (access_type{type} == access_type::WRITE) {
    get_rrpv(set, way) = maxRRPV - 1;
    get_reprieve_budget(set, way) = NEUTRAL_BUDGET;
    return;
  }

  using namespace champsim::data::data_literals;
  // SHIP prediction
  auto SHCT_idx = ip.slice_lower<32_b>().to<std::size_t>() % SHCT_PRIME;
  auto counter_val = static_cast<int>(SHCT[triggering_cpu][SHCT_idx].value());

  get_rrpv(set, way) = maxRRPV - 1;
  if (SHCT[triggering_cpu][SHCT_idx].is_max())
    get_rrpv(set, way) = maxRRPV;

  // Choose between the two SHCT->budget mapping functions via set-dueling:
  // leader sets always use their assigned mapping; follower sets use
  // whichever mapping currently has fewer demand misses (tracked by PSEL).
  int set_type = get_set_type(set);
  bool use_B;
  if (set_type == 0)
    use_B = false;
  else if (set_type == 1)
    use_B = true;
  else
    use_B = (psel > PSEL_HALF);

  int budget = use_B ? compute_budget_B(counter_val) : compute_budget_A(counter_val);
  get_reprieve_budget(set, way) = static_cast<uint8_t>(budget);
}
