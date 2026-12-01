"""
Prompt construction for the search.

Both arms get identical prompts except for one section: the hierarchy-aware arm is told about
champsim::hierarchy_view, and the non-aware arm is told that only LLC-local information is available. Everything
else (task, interface, rules, baselines, parents, history) is the same, so the comparison isolates the value of the
cross-level signals.
"""

from .candidate import ALLOWED_CACHE_MEMBERS, ALLOWED_LOCAL_INCLUDES, ALLOWED_SYSTEM_INCLUDES, AWARE_ONLY_INCLUDES, PLACEHOLDER

SYSTEM = (
    'You are an expert computer architect who designs last-level cache (LLC) replacement policies and implements them '
    'in C++ for the ChampSim simulator. You write correct, compilable, efficient code, and you reason carefully about '
    'reuse behaviour and the interaction between cache levels.'
)


def hierarchy_description(geometry, mode):
    g = geometry
    lines = [
        f'- Single core, no prefetchers, {g["block_size"]}-byte blocks.',
        f'- L1D {g["l1d_kb"]} KB, L1I {g["l1i_kb"]} KB, L2 {g["l2_kb"]} KB {g["l2_ways"]}-way, '
        f'LLC {g["llc_kb"]} KB {g["llc_ways"]}-way ({g["llc_sets"]} sets, {g["llc_sets"] * g["llc_ways"]} blocks).',
    ]
    if mode == 'inclusive':
        lines += [
            '- The hierarchy is INCLUSIVE: when the LLC evicts a block, every copy in the L2 and L1 is invalidated '
            '(an "inclusion victim"). A block that the L1/L2 keep hitting generates no LLC hits, so an LLC policy that '
            'only sees LLC accesses may think it is dead and evict it, which also removes it from the L1/L2.',
            '- Bypassing is not allowed in an inclusive LLC: find_victim must always return a way in [0, NUM_WAY).',
        ]
    else:
        lines += [
            '- The hierarchy is NON-INCLUSIVE: LLC evictions do not affect the L1/L2.',
            '- find_victim may return NUM_WAY to bypass a fill (never for access_type::WRITE).',
        ]
    return '\n'.join(lines)


INTERFACE = f'''```cpp
// {PLACEHOLDER}.h
#include "cache.h"
#include "modules.h"

class {PLACEHOLDER} : public champsim::modules::replacement
{{
  // your state here (sized from NUM_SET / NUM_WAY in the constructor)
public:
  explicit {PLACEHOLDER}(CACHE* cache);  // e.g. : replacement(cache), NUM_SET(cache->NUM_SET), NUM_WAY(cache->NUM_WAY)

  long find_victim(uint32_t triggering_cpu, uint64_t instr_id, long set, const champsim::cache_block* current_set,
                   champsim::address ip, champsim::address full_addr, access_type type);
  void update_replacement_state(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                                champsim::address victim_addr, access_type type, uint8_t hit);
  void replacement_cache_fill(uint32_t triggering_cpu, long set, long way, champsim::address full_addr, champsim::address ip,
                              champsim::address victim_addr, access_type type);  // required, see below
  void replacement_final_stats();                                                // optional
}};
```'''

CALL_SEMANTICS = f'''- find_victim(...) is called when a block must be filled into `set` and all NUM_WAY ways are valid. `current_set` points to the
  NUM_WAY blocks of that set; each has `valid`, `dirty`, `prefetch`, `reused` (has had a demand hit in the LLC since it was
  filled) and `address` fields. `full_addr`, `ip` and `type` describe the incoming block.
- update_replacement_state is called on EVERY LLC lookup: with hit=1 and the hit way on a hit, or with hit=0 and
  way == NUM_WAY on a miss (the block is not in the cache yet; use this only for training, never index state with it).
- replacement_cache_fill is called after every fill, with the filled way and the evicted block's address in victim_addr.
  Insertion decisions (e.g. the initial RRPV or recency of a new block) belong here. You MUST define it: ChampSim does not
  call update_replacement_state on fills for policies without it, so their insertion code silently never runs.
- `type` is access_type::LOAD, RFO, PREFETCH, WRITE (a writeback from the L2; ip is 0) or TRANSLATION.
- `full_addr` is the block address (offset bits zero). Use `full_addr.to<uint64_t>()` and `ip.to<uint64_t>()` for raw values.
- The inherited pointer `intern_` (type CACHE*) and the constructor's `cache` may only be used to read:
  {", ".join(sorted(ALLOWED_CACHE_MEMBERS))}.'''


def rules(budget_bits, allowed_l2, arm):
    includes = sorted(f'<{x}>' for x in ALLOWED_SYSTEM_INCLUDES) + sorted(f'"{x}"' for x in ALLOWED_LOCAL_INCLUDES)
    if arm == 'aware':
        includes += [f'"{x}"' for x in sorted(AWARE_ONLY_INCLUDES)]
    return f'''- Name the class {PLACEHOLDER} and the files {PLACEHOLDER}.h / {PLACEHOLDER}.cc. Put helper types inside the class, or
  prefix their names with {PLACEHOLDER}_ (other global names can clash with existing policies at link time).
- Allowed includes: {", ".join(includes)}.
- No file or network I/O, no threads, no access to cache internals or other levels{"" if arm == "aware" else ""}.
- Added state must fit in {budget_bits} bits ({budget_bits // 8192} KiB). List every hardware structure your policy adds
  (per-block fields, tables, counters, registers) in the STORAGE table; the harness sums entries x bits_per_entry and
  that sum is what is checked against the budget. A per-block field has NUM_SET x NUM_WAY entries (32768 at the LLC).
  (A 4-bit-per-block LRU stack is 32768 entries x 4 bits = 131072 bits; you may use fewer bits per block than the
  reference code if you account for them.) reads_per_access / writes_per_access are the average number of times the
  structure is read / written per LLC access (e.g. a per-block RRPV field read across the set in find_victim and written
  on hits and fills: reads 1, writes 1; a PC-indexed predictor read on every access and trained on evictions: reads 1,
  writes 0.5). They feed an energy estimate, so be realistic rather than exact.
- The code is compiled as C++17 with g++ (-O3 -Wall -Wextra). It must be deterministic and fast: it runs on every LLC access.
- Also choose the L2 replacement policy, one of: {", ".join(allowed_l2)}.'''


def signals_section(arm):
    if arm == 'aware':
        return '''## Cross-level signals (available to you)
You may read the state of the upper levels (L2, L1D, L1I) through a read-only view:
```cpp
#include "hierarchy_view.h"
// as a member:   champsim::hierarchy_view view;   initialised in the constructor with   view(cache)
view.upper_resident(addr)      // true if the L2 or an L1 holds a valid copy of the block
view.upper_rereferenced(addr)  // true if an upper-level copy has had a demand hit since it was filled there
```
Typical use is on candidate victims (`current_set[w].address`) or the incoming block (`full_addr`). Note that a block that was
just filled into the LLC is also resident in the L2 right after the fill. In hardware each query is a message to the L2 (and the
re-reference signal needs one bit per L2/L1 block), so prefer a small number of queries per eviction. Every query is
counted and reported per trace as "Upper-level queries PKI" (queries per thousand instructions), and that message traffic
is part of the policy's reported cost.'''
    return '''## Information available
The policy may only use information local to the LLC: the accesses it sees, the blocks in the set, and its own state. It has no
visibility into the L2 or L1 caches.'''


def format_baselines(baselines):
    lines = ['| Policy (L2 LRU) | Geomean speedup over LRU | Worst trace |', '|---|---|---|']
    for name, score in baselines.items():
        lines.append(f'| {name} | {score["fitness"]:.4f} | {score["worst_speedup"]:.3f} ({score["worst_trace"]}) |')
    return '\n'.join(lines)


def format_candidate(c, label, show_code=True):
    s = c.get('score') or {}
    parts = [f'### {label}: {c["id"]}', f'Idea: {c.get("idea") or "(seed policy)"}', f'L2 policy: {c.get("l2_policy", "lru")}']
    if c.get('storage_bits', -1) >= 0:
        parts.append(f'Storage: {c["storage_bits"]} bits ({c["storage_bits"] / 8192:.1f} KiB)')
    if s.get('fitness') is not None:
        parts.append(f'Fitness (geomean speedup over LRU): {s["fitness"]:.4f}; worst trace {s["worst_trace"]} at {s["worst_speedup"]:.3f}')
        queries = any(v.get('llc_hier_queries_pki', 0) > 0 for v in s['per_trace'].values())
        head = '| Trace | Speedup | LLC demand MPKI | L2 demand MPKI | Back-invalidations PKI |' + (' Upper-level queries PKI |' if queries else '')
        rows = [head, '|' + '---|' * (head.count('|') - 1)]
        for stem, v in s['per_trace'].items():
            row = f'| {stem} | {v["speedup"]:.3f} | {v["llc_demand_mpki"]:.2f} | {v["l2_demand_mpki"]:.2f} | {v["llc_back_inval_pki"]:.2f} |'
            rows.append(row + (f' {v.get("llc_hier_queries_pki", 0):.1f} |' if queries else ''))
        parts.append('\n'.join(rows))
    if c.get('insight'):
        parts.append(f'Analysis of this result: {c["insight"]}')
    if show_code:
        parts.append(f'```cpp\n// FILE: {PLACEHOLDER}.h\n{c["header"].strip()}\n```\n```cpp\n// FILE: {PLACEHOLDER}.cc\n{c["source"].strip()}\n```')
    return '\n\n'.join(parts)


def format_history(history):
    if not history:
        return '(none yet)'
    lines = ['| Candidate | Result | Idea |', '|---|---|---|']
    for c in history:
        s = c.get('score') or {}
        result = f'{s["fitness"]:.4f}' if s.get('fitness') is not None else f'failed: {c.get("failure", c.get("status", "?"))}'
        idea = (c.get('idea') or '').replace('|', '/')
        lines.append(f'| {c["id"]} | {result[:80]} | {idea[:220]} |')
    return '\n'.join(lines)


OUTPUT_FORMAT = f'''Respond in exactly this format:

IDEA: <two to four sentences: what the policy does and why it should beat the parent(s)>
L2_POLICY: <lru or srrip>
STORAGE:
```json
[
  {{"name": "RRPV per block", "entries": 32768, "bits_per_entry": 2, "reads_per_access": 1, "writes_per_access": 1}},
  {{"name": "PSEL counter", "entries": 1, "bits_per_entry": 10, "reads_per_access": 1, "writes_per_access": 0.05}}
]
```
(one object per added structure; integer literals for entries and bits_per_entry, no expressions)

```cpp
// FILE: {PLACEHOLDER}.h
...complete header...
```

```cpp
// FILE: {PLACEHOLDER}.cc
...complete source...
```'''


def generation_prompt(task, parents, history, operator):
    """
    task: dict with geometry, mode, arm, budget_bits, allowed_l2, n_traces, baselines.
    operator: 'mutate' (one parent) or 'crossover' (two parents).
    """
    if operator == 'crossover':
        instruction = ('Design a new policy that combines the strongest mechanisms of Parent A and Parent B. Explain which parts '
                       'you take from each and why they should work together.')
    else:
        instruction = ('Design an improved policy derived from the parent. Make one coherent, well-motivated change to the '
                       'mechanism (not just retuning a constant), targeting the traces where the parent loses or gains least.')

    parent_text = '\n\n'.join(format_candidate(p, label) for p, label in zip(parents, ['Parent A', 'Parent B'] if len(parents) > 1 else ['Parent']))

    user = f'''# Task
Design an LLC replacement policy for ChampSim that maximises the geometric-mean IPC speedup over LRU (LRU at both the L2 and
the LLC) across {task["n_traces"]} memory-intensive SPEC CPU 2006/2017 traces. Large slowdowns on any single trace are also
undesirable.

## Hierarchy
{hierarchy_description(task["geometry"], task["mode"])}

## Interface
{INTERFACE}

{CALL_SEMANTICS}

{signals_section(task["arm"])}

## Rules
{rules(task["budget_bits"], task["allowed_l2"], task["arm"])}

## Baselines on these traces
{format_baselines(task["baselines"])}

## Recent attempts
{format_history(history)}

## Parent{"s" if len(parents) > 1 else ""}
{parent_text}

# Your job
{instruction}

{OUTPUT_FORMAT}'''
    return [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user}]


def repair_prompt(task, previous_text, problems, kind):
    what = 'The code does not compile' if kind == 'build' else 'The response breaks the rules of the task'
    user = f'''{what}. Fix only these problems and keep the idea of the policy.

## Problems
```
{problems.strip()}
```

## Reminder of the interface
{INTERFACE}

{CALL_SEMANTICS}

{signals_section(task["arm"])}

## Rules
{rules(task["budget_bits"], task["allowed_l2"], task["arm"])}

## Your previous response
{previous_text.strip()}

{OUTPUT_FORMAT}'''
    return [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user}]


def analysis_prompt(child, parent):
    rows = ['| Trace | Parent speedup | New speedup | New LLC MPKI | New back-invalidations PKI |', '|---|---|---|---|---|']
    ps, cs = (parent.get('score') or {}).get('per_trace', {}), (child.get('score') or {}).get('per_trace', {})
    for stem, v in cs.items():
        pv = ps.get(stem, {}).get('speedup')
        rows.append(f'| {stem} | {pv:.3f} | {v["speedup"]:.3f} | {v["llc_demand_mpki"]:.2f} | {v["llc_back_inval_pki"]:.2f} |' if pv
                    else f'| {stem} | - | {v["speedup"]:.3f} | {v["llc_demand_mpki"]:.2f} | {v["llc_back_inval_pki"]:.2f} |')
    user = f'''A new LLC replacement policy was derived from a parent and simulated.

Parent: {parent["id"]}, fitness {(parent.get("score") or {}).get("fitness") or float("nan"):.4f}. Idea: {parent.get("idea") or "(seed policy)"}
New: {child["id"]}, fitness {child["score"]["fitness"]:.4f}. Idea: {child.get("idea")}

{chr(10).join(rows)}

In at most 100 words of plain text: say whether the change helped, on which traces it helped or hurt and the most likely reason,
and one concrete suggestion for the next modification.'''
    return [{'role': 'system', 'content': 'You are a computer architect analysing cache replacement experiments. Be concise and specific.'},
            {'role': 'user', 'content': user}]
