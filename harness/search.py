"""
The evolutionary search loop.

Each generation:
  1. Generate: for each slot, pick parent(s) from the evaluated candidates, ask the LLM for a new policy, and check
     it against the interface rules of this arm (with up to `static_repairs` repair requests).
  2. Build: compile every generated candidate; send compiler errors back for repair (up to `build_repairs` rounds).
  3. Simulate: run every built candidate on the search traces, as one batch.
  4. Analyse (optional): ask the LLM for a short analysis of each result versus its first parent; future prompts
     show it next to the candidate.

Every candidate is a directory under runs/<name>/candidates/<id>/ with a candidate.json record that is rewritten
after every stage. Rerunning `python -m harness run <config>` resumes from whatever stage each candidate reached,
so a run can be stopped at any time, including when the daily token allowance runs out.
"""

import json
import os
import random
import re
import shutil
import time

from . import candidate as cand
from . import evaluate as ev
from . import prompts
from .llm import BudgetExhausted, ChatClient, usage_from_log

class EnvironmentProblem(RuntimeError):
    """Every candidate of a generation failed for the same outside reason; stop instead of burning LLM calls."""


TERMINAL = {'evaluated', 'static_failed', 'build_failed', 'sim_failed', 'llm_failed'}


class Run:
    def __init__(self, cfg, llm=None, analyzer=None):
        self.cfg = cfg
        self.dir = cfg['run_dir']
        self.cand_dir = os.path.join(self.dir, 'candidates')
        os.makedirs(self.cand_dir, exist_ok=True)
        self._snapshot_config()

        s = cfg['search']
        self.budget_bits = int(s['storage_budget_kib'] * 8192)
        self.allowed_l2 = list(s['l2_policies'])

        traces = ev.read_trace_list(cfg['search_traces'])
        self.evaluator = ev.Evaluator(cfg['champsim'], traces, cfg['baseline_results'], cfg['baseline_config'])
        self.executor = ev.make_executor(cfg['champsim'], cfg['executor'])

        log_path = os.path.join(self.dir, 'llm_log.jsonl')
        l = cfg['llm']
        self.llm = llm or ChatClient(l['model'], log_path=log_path, temperature=l['temperature'], max_output_tokens=l['max_output_tokens'],
                                     timeout_s=l['timeout_seconds'], budget_calls=l['budget_calls'], budget_tokens=l['budget_tokens'],
                                     prior_usage=usage_from_log(log_path), reasoning_effort=l.get('reasoning_effort', ''))
        self.analyzer_model = l.get('analyzer_model') or None
        self.llm_failures = 0
        self.records = {}
        self._load()
        self._ensure_seeds()
        self.task = self._task()

    # -- Persistence ------------------------------------------------------------------------------------------------

    def _snapshot_config(self):
        dest = os.path.join(self.dir, 'config.toml')
        if not os.path.exists(dest):
            shutil.copy(self.cfg['config_path'], dest)

    def _load(self):
        for cid in sorted(os.listdir(self.cand_dir)):
            path = os.path.join(self.cand_dir, cid, 'candidate.json')
            if os.path.exists(path):
                with open(path) as f:
                    self.records[cid] = json.load(f)

    def save(self, rec):
        d = os.path.join(self.cand_dir, rec['id'])
        os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, 'candidate.json.tmp')
        with open(tmp, 'w') as f:
            json.dump(rec, f, indent=1)
        os.replace(tmp, os.path.join(d, 'candidate.json'))
        self.records[rec['id']] = rec

    def class_name(self, cid):
        return f'cand_{self.cfg["name"]}_{cid}'

    # -- Seeds and task ---------------------------------------------------------------------------------------------

    def _ensure_seeds(self):
        for module, config in self.cfg['seeds'].items():
            cid = f'seed_{module}'
            if cid in self.records:
                continue
            header, source = cand.load_seed(self.cfg['champsim'], module)
            score = self.evaluator.score_config(config)
            if score['fitness'] is None:
                raise FileNotFoundError(f'seed {module}: baseline {config} has no results for {", ".join(score["missing"])}')
            self.save({'id': cid, 'generation': 0, 'status': 'evaluated', 'seed_of': module, 'baseline_config': config,
                       'idea': f'The repository {module} policy (baseline {config}).', 'l2_policy': 'lru',
                       'header': header, 'source': source, 'score': score, 'parents': [],
                       'storage_table': (table := cand.seed_storage(module)), 'storage_bits': sum(r['bits'] for r in table)})

    def _task(self):
        with open(self.cfg['base_config']) as f:
            base = json.load(f)
        block = base.get('block_size', 64)

        def kb(c, sets, ways):
            return base.get(c, {}).get('sets', sets) * base.get(c, {}).get('ways', ways) * block // 1024

        geometry = {
            'block_size': block,
            'l1d_kb': kb('L1D', 64, 12), 'l1i_kb': kb('L1I', 64, 8),
            'l2_kb': kb('L2C', 1024, 8), 'l2_ways': base.get('L2C', {}).get('ways', 8),
            'llc_kb': kb('LLC', 2048, 16), 'llc_ways': base.get('LLC', {}).get('ways', 16), 'llc_sets': base.get('LLC', {}).get('sets', 2048),
        }
        baselines = {r['seed_of'].upper(): r['score'] for r in self.records.values() if r.get('seed_of')}
        return {'geometry': geometry, 'mode': self.cfg['mode'], 'arm': self.cfg['arm'], 'budget_bits': self.budget_bits,
                'allowed_l2': self.allowed_l2, 'n_traces': len(self.evaluator.stems), 'baselines': baselines}

    # -- Selection --------------------------------------------------------------------------------------------------

    def evaluated(self):
        pool = [r for r in self.records.values() if r['status'] == 'evaluated' and r['score'].get('fitness') is not None]
        return sorted(pool, key=lambda r: -r['score']['fitness'])

    def pick_parents(self, rng):
        s = self.cfg['search']
        pool = self.evaluated()

        def pick_one(exclude=()):
            options = [r for r in pool if r['id'] not in exclude] or pool
            if rng.random() < s['elite_probability']:
                return rng.choice(options[:s['elite_size']])
            contenders = rng.sample(options, min(3, len(options)))
            return max(contenders, key=lambda r: r['score']['fitness'])

        first = pick_one()
        if len(pool) > 1 and rng.random() < s['crossover_probability']:
            return 'crossover', [first, pick_one(exclude=(first['id'],))]
        return 'mutate', [first]

    def history(self, exclude):
        done = [r for r in self.records.values() if r['status'] in TERMINAL and not r.get('seed_of') and r['id'] not in exclude]
        return sorted(done, key=lambda r: r['id'])[-self.cfg['search']['history_size']:]

    # -- LLM steps --------------------------------------------------------------------------------------------------

    def _llm_dir(self, rec):
        return os.path.join(self.cand_dir, rec['id'], 'llm')

    def _apply_response(self, rec, text):
        """Parse a response into the record; return a list of problems (parse errors and rule violations)."""
        parsed = cand.parse_response(text)
        rec['response_text'] = text
        rec.update({'idea': parsed.idea, 'l2_policy': parsed.l2_policy, 'storage_bits': parsed.storage_bits,
                    'storage_table': parsed.storage_table, 'header': parsed.header, 'source': parsed.source})
        if parsed.errors:
            return parsed.errors
        return cand.check_policy(parsed.header, parsed.source, self.cfg['arm'], parsed.storage_bits, self.budget_bits,
                                 parsed.l2_policy, self.allowed_l2)

    def generate(self, rec):
        rng = random.Random(f'{self.cfg["seed"]}-{rec["id"]}')
        operator, parents = self.pick_parents(rng)
        rec.update({'operator': operator, 'parents': [p['id'] for p in parents], 'repairs': rec.get('repairs', 0), 'status': 'pending_llm'})
        self.save(rec)

        messages = prompts.generation_prompt(self.task, parents, self.history(exclude=rec['parents']), operator)
        resp = self.llm.chat(messages, purpose='generate', log_dir=self._llm_dir(rec))
        if self._unusable(rec, resp):
            return
        text = resp.text
        problems = self._apply_response(rec, text)

        for _ in range(self.cfg['search']['static_repairs']):
            if not problems:
                break
            rec['repairs'] += 1
            self.save(rec)
            resp = self.llm.chat(prompts.repair_prompt(self.task, text, '\n'.join(problems), 'static'), purpose='repair_static',
                                 log_dir=self._llm_dir(rec))
            if self._unusable(rec, resp):
                return
            text = resp.text
            problems = self._apply_response(rec, text)

        if problems:
            rec.update({'status': 'static_failed', 'failure': '; '.join(problems)[:1000]})
        else:
            rec.update({'status': 'generated', 'failure': ''})
        self.save(rec)

    def _unusable(self, rec, resp):
        """An empty or cut-off answer is not worth repairing (a repair would hit the same limit): fail the candidate."""
        if getattr(resp, 'truncated', False) or not resp.text.strip():
            why = (f'the response was cut off at max_output_tokens = {self.cfg["llm"]["max_output_tokens"]} (reasoning tokens count '
                   'toward it); raise [llm] max_output_tokens or lower reasoning_effort') if getattr(resp, 'truncated', False) else 'the response was empty'
            rec.update({'status': 'llm_failed', 'failure': why, 'response_text': resp.text})
            self.save(rec)
            self.llm_failures += 1
            return True
        return False

    def repair_build(self, rec):
        rec['repairs'] = rec.get('repairs', 0) + 1
        rec['build_repairs'] = rec.get('build_repairs', 0) + 1
        resp = self.llm.chat(prompts.repair_prompt(self.task, rec['response_text'], rec['build_errors'], 'build'), purpose='repair_build',
                             log_dir=self._llm_dir(rec))
        if self._unusable(rec, resp):
            return
        text = resp.text
        problems = self._apply_response(rec, text)
        if problems:
            rec.update({'status': 'static_failed', 'failure': 'after build repair: ' + '; '.join(problems)[:900]})
        else:
            rec['status'] = 'generated'
        self.save(rec)

    def analyse(self, rec):
        parent = self.records.get(rec['parents'][0]) if rec.get('parents') else None
        if not parent or not self.cfg['llm']['analyze']:
            return
        text = self.llm.chat(prompts.analysis_prompt(rec, parent), purpose='analyse', log_dir=self._llm_dir(rec), model=self.analyzer_model,
                             temperature=0.2).text
        rec['insight'] = ' '.join(text.split())[:1200]
        self.save(rec)

    # -- Build and simulate -----------------------------------------------------------------------------------------

    def build(self, recs):
        items = []
        for rec in recs:
            d = os.path.join(self.cand_dir, rec['id'])
            name = self.class_name(rec['id'])
            module_root = os.path.join(d, 'module')
            shutil.rmtree(module_root, ignore_errors=True)
            module = cand.write_module(module_root, name, rec['header'], rec['source'])
            config = ev.make_candidate_config(self.cfg['base_config'], name, module, rec['l2_policy'], os.path.join(d, 'champsim_config.json'))
            items.append({'config': config, 'class_name': name, 'dest': os.path.join(d, 'bin', name), 'log': os.path.join(d, 'build.log')})
        x = self.cfg['executor']
        results = ev.build_candidates(self.cfg['champsim'], items, jobs=x['build_jobs'], prefix=x['build_prefix'])
        for rec in recs:
            r = results.get(self.class_name(rec['id']), {'ok': False, 'errors': 'no build result'})
            if r['ok']:
                rec.update({'status': 'built', 'binary': r['binary'], 'build_errors': ''})
            else:
                rec.update({'status': 'build_error', 'build_errors': r['errors']})
            self.save(rec)

    def simulate(self, recs):
        jobs = []
        for rec in recs:
            res_dir = os.path.join(self.cand_dir, rec['id'], 'results')
            for trace, stem in zip(self.evaluator.traces, self.evaluator.stems):
                if not os.path.exists(os.path.join(res_dir, stem + '.json')):
                    jobs.append((rec['binary'], trace, os.path.join(res_dir, stem)))
        if jobs:
            gen_dir = os.path.join(self.dir, 'sim', f'batch_{int(time.time())}')
            jobs_file = os.path.join(gen_dir, 'jobs.txt')
            ev.write_jobs_file(jobs_file, jobs, self.cfg['warmup'], self.cfg['sim'])
            print(f'    simulating {len(jobs)} runs ({len(recs)} candidates x {len(self.evaluator.stems)} traces)', flush=True)
            self.executor.run(jobs_file, len(jobs), os.path.join(gen_dir, 'logs'))

        for rec in recs:
            res_dir = os.path.join(self.cand_dir, rec['id'], 'results')
            results = {}
            for stem in self.evaluator.stems:
                path = os.path.join(res_dir, stem + '.json')
                results[stem] = self.evaluator.parse(path) if os.path.exists(path) else None
            score = self.evaluator.score(results)
            if score['fitness'] is not None:
                rec.update({'status': 'evaluated', 'score': score})
            else:
                tail = ''
                for stem in score['missing'][:1]:
                    for ext in ('.log', '.log.tmp'):
                        p = os.path.join(res_dir, stem + ext)
                        if os.path.exists(p):
                            with open(p, errors='replace') as f:
                                tail = f.read()[-600:]
                rec.update({'status': 'sim_failed', 'score': score, 'failure': f'no result for {len(score["missing"])} trace(s); {tail.strip()}'[:1000]})
            self.save(rec)

    # -- The loop ---------------------------------------------------------------------------------------------------

    def generation_records(self, g):
        n = self.cfg['search']['candidates_per_generation']
        recs = []
        for i in range(n):
            cid = f'g{g:02d}_{i:02d}'
            recs.append(self.records.get(cid) or {'id': cid, 'generation': g, 'status': 'new'})
        return recs

    def run_generation(self, g):
        recs = self.generation_records(g)
        if all(r['status'] in TERMINAL for r in recs):
            return False
        print(f'Generation {g}', flush=True)

        for rec in recs:
            if rec['status'] in ('new', 'pending_llm'):
                self.generate(rec)

        for _ in range(self.cfg['search']['build_repairs'] + 1):
            to_build = [r for r in recs if r['status'] == 'generated']
            if to_build:
                print(f'    building {len(to_build)} candidates', flush=True)
                self.build(to_build)
            broken = [r for r in recs if r['status'] == 'build_error']
            for rec in broken:
                if rec.get('build_repairs', 0) < self.cfg['search']['build_repairs']:
                    self.repair_build(rec)
                else:
                    rec.update({'status': 'build_failed', 'failure': 'compile errors: ' + rec['build_errors'][:900]})
                    self.save(rec)
            if not any(r['status'] == 'generated' for r in recs):
                break

        to_sim = [r for r in recs if r['status'] == 'built']
        if to_sim:
            self.simulate(to_sim)
            if all(r['status'] == 'sim_failed' for r in to_sim):
                # Every simulation failing points at the environment (modules, paths, traces), not at the policies.
                # Keep the generated code and rebuild it on resume instead of spending LLM calls on more candidates.
                for r in to_sim:
                    r.update({'status': 'generated', 'env_failure': r.get('failure', '')})
                    self.save(r)
                raise EnvironmentProblem(f'all {len(to_sim)} candidates failed in simulation; first failure: {to_sim[0]["env_failure"][:600]}')

        for rec in recs:
            if rec['status'] == 'evaluated' and 'insight' not in rec:
                self.analyse(rec)

        self.report_generation(g, recs)
        if recs and all(r['status'] == 'llm_failed' for r in recs):
            failure = recs[0].get('failure', '')
            for r in recs:  # generate them again once the cause is fixed
                r.update({'status': 'new', 'llm_failure': r.get('failure', '')})
                self.save(r)
            raise EnvironmentProblem(f'every candidate of generation {g} failed in the LLM step: {failure}')
        return True

    def report_generation(self, g, recs):
        counts = {}
        for r in recs:
            counts[r['status']] = counts.get(r['status'], 0) + 1
        best = self.evaluated()[0]
        gen_best = max((r for r in recs if r['status'] == 'evaluated'), key=lambda r: r['score']['fitness'], default=None)
        print(f'    statuses: {", ".join(f"{k} {v}" for k, v in sorted(counts.items()))}', flush=True)
        if gen_best:
            print(f'    best this generation: {gen_best["id"]} {gen_best["score"]["fitness"]:.4f}', flush=True)
        print(f'    best overall: {best["id"]} {best["score"]["fitness"]:.4f}; LLM usage so far: {self.llm.usage.calls} calls, '
              f'{self.llm.usage.total_tokens} tokens', flush=True)

    def run(self):
        print(f'Compiler: g++ {ev.compiler_version()} (candidates link libstdc++ statically)', flush=True)
        try:
            for g in range(1, self.cfg['search']['generations'] + 1):
                self.run_generation(g)
        except BudgetExhausted as e:
            print(f'\nStopping: {e}\nEverything so far is saved; rerun the same command to resume.', flush=True)
            return 3
        except EnvironmentProblem as e:
            print(f'\nStopping: {e}\nFix the cause and rerun the same command to resume. Candidates that failed in '
                  'simulation keep their code and are rebuilt without new LLM calls.', flush=True)
            return 4
        print(f'\nSearch complete. Best: {self.evaluated()[0]["id"]} ({self.evaluated()[0]["score"]["fitness"]:.4f})', flush=True)
        return 0
