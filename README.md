# cache_hierarchy_agent

LLM-driven evolutionary search for LLC replacement policies in ChampSim, with and without access to cross-level
(L2/L1) signals. The two search arms are identical except for what candidate policies may observe, so comparing them
isolates the value of hierarchy information from the value of LLM search itself.

The simulator is the `ChampSim_CacheHierarchy` submodule (inclusive/non-inclusive hierarchies, Mockingjay, QBS, and the
`champsim::hierarchy_view` interface used here).

## How it works

```
for each generation:
  for each of N slots:   pick parent(s) -> LLM proposes a policy -> check interface rules (repair once if broken)
  build all candidates   (compile errors are sent back for repair, up to 2 rounds)
  simulate all candidates on the search traces (one SLURM array)
  score: geomean IPC speedup over LRU/LRU on the same hierarchy
  analyse each result versus its parent (short LLM note shown in later prompts)
```

- **Seeds** are the repository's LRU, SRRIP and SHiP policies, scored from their existing baseline results.
- **Parents** are chosen from the best evaluated candidates (elitism plus tournament); a quarter of the time two parents
  are combined.
- **Prompts** contain the task, the exact ChampSim interface and call semantics, the rules, the seed baselines on the
  search traces, the parent code with its per-trace results and analysis, and a short history of recent attempts.
- **Everything is saved per candidate** under `runs/<name>/candidates/<id>/`: `candidate.json` (status, idea, code,
  scores), the module source, the ChampSim configuration, the build log, the binary, per-trace results, and every LLM
  prompt and response. `runs/<name>/llm_log.jsonl` has one line per LLM call (model, tokens, latency, prompt file).
- **Runs resume.** Stopping at any point (Ctrl-C, a lost login session, or the token budget) loses nothing; rerun the
  same command and each candidate continues from the stage it reached.

### What each arm may see

| | hierarchy-aware (`arm = "aware"`) | non-aware (`arm = "unaware"`) |
|---|---|---|
| The LLC set, its blocks (`valid`, `dirty`, `prefetch`, `reused`, `address`), the access (`ip`, `type`, address) | yes | yes |
| Cache geometry (`NUM_SET`, `NUM_WAY`, `NAME`, `OFFSET_BITS`, `bypass_allowed()`) | yes | yes |
| `champsim::hierarchy_view`: `upper_resident(addr)`, `upper_rereferenced(addr)` | yes | **no** |
| Any other cache internals or other levels (`upper_caches`, `block`, `MSHR`, ...) | no | no |

The rules are checked statically on every response (comments and strings are ignored), along with an include
whitelist, a ban on I/O and casts that escape the type system, and the declared storage budget. The checks target an
LLM reaching for internals, not an adversary, so every candidate's code is kept for inspection. Declared storage is
checked against the budget but not measured from the code.

### Hardware cost data

Each response declares its added state as a JSON table, one row per hardware structure:

```json
[{"name": "RRPV per block", "entries": 32768, "bits_per_entry": 2, "reads_per_access": 1, "writes_per_access": 1}]
```

The harness sums `entries x bits_per_entry` itself and checks that total against the budget. A malformed table, or one
that disagrees with an optional `STORAGE_BITS` line, is sent back for repair. The seeds get hand-written tables for a
hardware implementation (`candidate.seed_storage`): LRU 128 Kbit, SRRIP 64 Kbit, SHiP 256 Kbit (exactly the 32 KiB
budget). The read/write rates are the model's estimates and only feed an energy figure.

Every `hierarchy_view` query is counted by the LLC (`hierarchy queries resident` / `rereferenced` in the JSON stats, and
`llc_hier_queries_pki` in the scores), so the aware arm's message traffic is measured, not declared. The aware arm's
`upper_rereferenced` also needs one reuse bit per L2/L1 block. That cost sits outside the LLC budget and is reported
separately.

```bash
python3 -m harness costs configs/aware_s1.toml   # runs/<name>/costs.csv: one row per structure, with fitness and query PKI
```

`costs.csv` is the input for a post-hoc CACTI estimate (area and energy per structure). CACTI is not run inside the loop.

Candidates must define `replacement_cache_fill`. ChampSim only calls `update_replacement_state` on fills for policies
that define it, so a policy without it has insertion code that never runs. (This is why the repository's SRRIP inserts
at the distant position: see "Known issues".)

## Setup on Grace

```bash
cd $SCRATCH
git clone --recurse-submodules <this repo> cache_hierarchy_agent && cd cache_hierarchy_agent
# Build ChampSim's dependencies once (login node; compute nodes may not have internet)
module load GCCcore/13.3.0 Python/3.12.3
(cd ChampSim_CacheHierarchy && vcpkg/bootstrap-vcpkg.sh && vcpkg/vcpkg install)
```

The search reuses the baseline results for normalisation and for the seeds. If those results are in a different clone,
either copy `experiments/baseline/results/` into the submodule, or set `baseline_results` in the run configs to that
clone's results directory.

### API key

Keep the key out of the repository. Store it in a file only you can read, and export it in the shell that runs the
search:

```bash
echo 'YOUR_KEY' > ~/.tamu_api_key && chmod 600 ~/.tamu_api_key
export TAMUS_AI_CHAT_API_KEY=$(cat ~/.tamu_api_key)
export TAMUS_AI_CHAT_API_ENDPOINT=https://chat-api.tamu.ai
python3 -m harness models                       # list the models your key can use
python3 -m harness ping --model protected.gemini-2.5-flash-lite
```

Pick one model and set it in all four configs (`[llm] model`). A stronger code model gives a higher validity rate;
whichever you choose, use the same one for every run.

### Trace split

```bash
python3 -m harness split    # writes splits/design.txt (15), splits/heldout.txt (8), splits/search.txt (8 of the design traces)
```

The split is stratified by LLC demand MPKI (from `bl01`) and seeded, so it is reproducible. Make it once, commit it, and
never change it after the first search. The search evaluates candidates on `search.txt`; `heldout.txt` is used only by
`python3 -m harness heldout` at the end. To search on all 15 design traces instead, run `split --search 15` (double the
simulation cost).

## Running

Run the driver on a login node inside `tmux` (it mostly waits; simulations go to SLURM, and the LLM calls need the
internet):

```bash
tmux new -s search
export TAMUS_AI_CHAT_API_KEY=$(cat ~/.tamu_api_key)
module load GCCcore/13.3.0 Python/3.12.3
python3 -m harness run configs/aware_s1.toml
# detach with Ctrl-b d; reattach with: tmux attach -t search
```

Run the four configurations (`aware_s1`, `aware_s2`, `unaware_s1`, `unaware_s2`) in separate tmux windows at the same time
or one after another. Builds are serialised by a lock in the ChampSim tree; simulations run in parallel.

Compiling happens on the node running the driver. To compile on a compute node instead, set
`build_prefix = "srun -c 8 --mem=16G -t 01:00:00"` in `[executor]`.

```bash
python3 -m harness status configs/aware_s1.toml                 # per-generation summary, top candidates, token usage
python3 -m harness heldout configs/aware_s1.toml --top 1        # final evaluation on the held-out traces
```

`heldout` simulates the best candidate(s) on the held-out traces and prints them next to the baselines listed in
`[evaluate] compare` (LRU, SRRIP, SHiP and the three QBS variants), and writes `runs/<name>/heldout.json`.

## Cost

Per run, with the defaults (8 generations x 8 candidates, 8 search traces, 50M + 100M instructions):

- **Simulation:** 64 candidates x 8 traces x about 15 minutes = about 130 CPU-hours; four runs about 520 CPU-hours.
  A generation takes roughly 20-40 minutes of wall time if the array runs in parallel.
- **LLM:** about 2-3 calls per candidate (generation, occasional repairs, analysis), a few thousand to about ten
  thousand tokens each. `budget_calls = 250` per run caps this; when it, or the daily allowance, runs out the run
  stops cleanly and resumes when rerun.

## Testing without an API key

```bash
python3 -m unittest discover -s tests -t .      # parsing and interface-rule tests
python3 -m tests.run_fake <config.toml>         # a full search with a scripted fake LLM (use a local executor config)
```

## Known issues

- **ChampSim's SRRIP never sees fills.** For policies that do not define `replacement_cache_fill`, ChampSim's fallback
  calls `update_replacement_state` with `hit=false`, but a filter in `CACHE::replacement_module_model` drops every
  non-hit call unless the policy defines `replacement_cache_fill`. So `srrip` (and `qbs_srrip`) never run their insertion
  code: a filled block keeps the evicted block's RRPV, which is always the maximum, so SRRIP inserts at the distant
  position rather than at maxRRPV - 1. The SRRIP baselines therefore measure "RRIP with distant insertion". LRU, SHiP,
  Mockingjay, DRRIP and the other QBS variants define `replacement_cache_fill` and are unaffected.
- **The API caches responses by prompt.** Identical prompts (common within a generation: same parents, same history)
  came back as identical answers in under a second, whatever the temperature. The client adds a random request tag
  to every prompt so each call is answered fresh.
- **Reasoning tokens count toward `max_output_tokens`.** With reasoning models (Claude Sonnet 5 on this endpoint) a limit of
  8192 cut off most answers before or inside the code. The default is now 32000; `reasoning_effort` can lower the
  thinking spend. A cut-off or empty answer fails the candidate (`llm_failed`) rather than triggering a repair that would
  hit the same limit, and `llm_log.jsonl` records `finish_reason` for each call.
- **Compiler/runtime mismatch.** Candidates are compiled with whatever GCC the driver's shell has loaded (for example
  through `Python/3.13.1-GCCcore-14.2.0`), while the simulation jobs load GCCcore/13.3.0. They are now linked with
  `-static-libstdc++ -static-libgcc`, so they run whatever modules are loaded on the compute node.
- **Systematic failures stop the run.** If every candidate of a generation fails in simulation, or every one fails in the
  LLM step, the run stops (exit code 4) instead of spending calls on more generations. Simulation failures keep their
  code: after fixing the cause, rerunning rebuilds and simulates them without new generation calls.
