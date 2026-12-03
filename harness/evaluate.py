"""
Building and simulating candidates, and turning simulation output into fitness.

Builds happen in the ChampSim submodule, one candidate at a time, because config.sh rewrites shared build files.
A lock directory in the ChampSim tree stops two searches from building at the same time. Each finished binary is
moved into its candidate's directory, so the ChampSim bin/ folder stays clean.

Simulations go through the baseline's run_array.slurm, either as a SLURM array (on Grace) or as local processes,
so candidates are run and measured exactly like the baseline configurations. Results are parsed with the
baseline's collect_results.parse.
"""

import json
import math
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))


def baseline_tools(champsim_dir):
    """Import the baseline scripts from the ChampSim submodule (trace naming and result parsing)."""
    path = os.path.join(champsim_dir, 'experiments', 'baseline')
    if path not in sys.path:
        sys.path.insert(0, path)
    import collect_results  # noqa: E402
    import make_jobs  # noqa: E402
    return make_jobs.trace_stem, collect_results.parse


def read_trace_list(path):
    with open(path) as f:
        return [line.strip() for line in f if line.strip() and not line.lstrip().startswith('#')]


def geomean(xs):
    return math.exp(sum(math.log(x) for x in xs) / len(xs)) if xs else float('nan')


# -- Configurations -------------------------------------------------------------------------------------------------

def make_candidate_config(base_config_path, class_name, module_path, l2_policy, out_path):
    """A ChampSim configuration identical to the base one, with the candidate as the LLC policy."""
    with open(base_config_path) as f:
        cfg = json.load(f)
    cfg['executable_name'] = class_name
    cfg.setdefault('LLC', {})['replacement'] = os.path.abspath(module_path)
    cfg.setdefault('L2C', {})['replacement'] = l2_policy
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w') as f:
        json.dump(cfg, f, indent=2)
    return out_path


# -- Building -------------------------------------------------------------------------------------------------------

class BuildLock:
    """A lock directory in the ChampSim tree (mkdir is atomic on every filesystem, including Grace's /scratch)."""

    def __init__(self, champsim_dir, stale_after_s=3 * 3600, wait_s=6 * 3600):
        self.path = os.path.join(champsim_dir, '.harness_build.lock')
        self.stale_after_s = stale_after_s
        self.wait_s = wait_s

    def __enter__(self):
        start = time.time()
        while True:
            try:
                os.mkdir(self.path)
                with open(os.path.join(self.path, 'owner'), 'w') as f:
                    f.write(f'{socket.gethostname()} pid {os.getpid()} since {time.ctime()}\n')
                return self
            except FileExistsError:
                try:
                    age = time.time() - os.path.getmtime(self.path)
                except FileNotFoundError:
                    continue
                if age > self.stale_after_s:
                    shutil.rmtree(self.path, ignore_errors=True)
                    continue
                if time.time() - start > self.wait_s:
                    raise TimeoutError(f'could not acquire {self.path}; remove it if no other build is running')
                time.sleep(10)

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)


def error_excerpt(log_text, max_lines=60):
    """The compiler errors from a build log, with a little context, for the repair prompt."""
    lines = log_text.splitlines()
    picked = []
    for i, line in enumerate(lines):
        if 'error' in line or 'undefined reference' in line:
            picked.extend(lines[max(0, i - 2):i + 4])
        if len(picked) >= max_lines:
            break
    if not picked:
        picked = lines[-max_lines:]
    seen, out = set(), []
    for line in picked:
        if line not in seen:
            seen.add(line)
            out.append(line)
    return '\n'.join(out[:max_lines])


def static_runtime_env():
    """Environment for linking candidates against a static C++ runtime.

    Candidates are compiled with whatever compiler is loaded on the node running the driver, but the simulation jobs
    load their own modules (run_array.slurm: GCCcore/13.3.0). A binary linked against a newer libstdc++.so then fails
    on the compute node with "CXXABI_1.3.15 not found". Linking libstdc++ and libgcc statically makes the binary
    independent of the modules loaded at run time. (ChampSim's Makefile appends to LDFLAGS, so this adds to it.)
    """
    env = dict(os.environ)
    env['LDFLAGS'] = (env.get('LDFLAGS', '') + ' -static-libstdc++ -static-libgcc').strip()
    return env


def compiler_version():
    try:
        out = subprocess.run(['g++', '-dumpfullversion'], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or '?'
    except (OSError, subprocess.SubprocessError):
        return '?'


def build_batch(champsim_dir, items, jobs=8):
    """
    Build each item ({'config': path, 'class_name': name, 'dest': path, 'log': path}) in turn.
    Returns {class_name: {'ok': bool, 'binary': path or None, 'errors': text}}.
    """
    champsim_dir = os.path.abspath(champsim_dir)
    results = {}
    with BuildLock(champsim_dir):
        for item in items:
            name = item['class_name']
            os.makedirs(os.path.dirname(item['log']), exist_ok=True)
            built = os.path.join(champsim_dir, 'bin', name)
            if os.path.exists(built):
                os.remove(built)
            with open(item['log'], 'w') as log:
                rc = subprocess.run(['./config.sh', os.path.abspath(item['config'])], cwd=champsim_dir, stdout=log, stderr=subprocess.STDOUT).returncode
                if rc == 0:
                    # generated_environment.o is shared between configurations; always rebuild it (see experiments/baseline/build.sh)
                    for stale in ('generated_environment.o', 'generated_environment.d'):
                        try:
                            os.remove(os.path.join(champsim_dir, '.csconfig', stale))
                        except FileNotFoundError:
                            pass
                    rc = subprocess.run(['make', '-j', str(jobs)], cwd=champsim_dir, stdout=log, stderr=subprocess.STDOUT,
                                        env=static_runtime_env()).returncode
            with open(item['log']) as log:
                text = log.read()
            if rc == 0 and os.path.exists(built):
                os.makedirs(os.path.dirname(item['dest']), exist_ok=True)
                shutil.move(built, item['dest'])
                results[name] = {'ok': True, 'binary': item['dest'], 'errors': ''}
            else:
                results[name] = {'ok': False, 'binary': None, 'errors': error_excerpt(text)}
    return results


def build_candidates(champsim_dir, items, jobs=8, prefix=''):
    """
    Build a batch of candidates, either in this process or through a prefix command (e.g. "srun -c 8 -t 1:00:00")
    that runs `python -m harness build-batch` on a compute node.
    """
    if not items:
        return {}
    if not prefix:
        return build_batch(champsim_dir, items, jobs)

    manifest = os.path.join(os.path.dirname(items[0]['log']), '..', f'build_batch_{int(time.time())}.json')
    manifest = os.path.abspath(manifest)
    with open(manifest, 'w') as f:
        json.dump({'champsim': os.path.abspath(champsim_dir), 'jobs': jobs, 'items': items}, f, indent=1)
    cmd = shlex.split(prefix) + [sys.executable, '-m', 'harness', 'build-batch', manifest]
    subprocess.run(cmd, cwd=os.path.dirname(HERE), check=False)
    out = manifest + '.result.json'
    if not os.path.exists(out):
        return {i['class_name']: {'ok': False, 'binary': None, 'errors': f'the build command did not produce {out}: {" ".join(cmd)}'} for i in items}
    with open(out) as f:
        return json.load(f)


# -- Simulation -----------------------------------------------------------------------------------------------------

def write_jobs_file(path, jobs, warmup, sim):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        for binary, trace, stem in jobs:
            f.write(f'{binary} {trace} {stem} {warmup} {sim}\n')


class LocalExecutor:
    """Runs simulations as local processes through run_array.slurm (with SLURM_ARRAY_TASK_ID set by hand)."""

    def __init__(self, champsim_dir, parallel=4, timeout_s=4 * 3600):
        self.champsim_dir = os.path.abspath(champsim_dir)
        self.parallel = parallel
        self.timeout_s = timeout_s

    def run(self, jobs_file, n, log_dir):
        script = os.path.join(self.champsim_dir, 'experiments', 'baseline', 'run_array.slurm')
        os.makedirs(log_dir, exist_ok=True)

        def one(i):
            env = dict(os.environ, SLURM_ARRAY_TASK_ID=str(i), JOBS_FILE=jobs_file)
            with open(os.path.join(log_dir, f'local_{i}.out'), 'w') as log:
                try:
                    subprocess.run(['bash', script], cwd=self.champsim_dir, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=self.timeout_s)
                except subprocess.TimeoutExpired:
                    log.write(f'\nTimed out after {self.timeout_s} s\n')

        with ThreadPoolExecutor(max_workers=self.parallel) as pool:
            list(pool.map(one, range(1, n + 1)))


class SlurmExecutor:
    """Submits simulations as one SLURM array of run_array.slurm and waits for it to leave the queue."""

    def __init__(self, champsim_dir, max_concurrent=100, sbatch_args=(), poll_s=60, timeout_s=12 * 3600):
        self.champsim_dir = os.path.abspath(champsim_dir)
        self.max_concurrent = max_concurrent
        self.sbatch_args = list(sbatch_args)
        self.poll_s = poll_s
        self.timeout_s = timeout_s

    def run(self, jobs_file, n, log_dir):
        script = os.path.join(self.champsim_dir, 'experiments', 'baseline', 'run_array.slurm')
        os.makedirs(log_dir, exist_ok=True)
        cmd = ['sbatch', '--parsable', f'--array=1-{n}%{self.max_concurrent}', f'--export=ALL,JOBS_FILE={jobs_file}',
               f'--output={os.path.join(log_dir, "slurm_%A_%a.out")}', *self.sbatch_args, script]
        out = subprocess.run(cmd, cwd=self.champsim_dir, capture_output=True, text=True)
        if out.returncode != 0:
            raise RuntimeError(f'sbatch failed: {out.stderr.strip()}')
        job_id = out.stdout.strip().split(';')[0]
        print(f'    submitted SLURM array {job_id} ({n} simulations)', flush=True)

        start = time.time()
        while time.time() - start < self.timeout_s:
            q = subprocess.run(['squeue', '-h', '-j', job_id, '-o', '%i'], capture_output=True, text=True)
            if q.returncode == 0 and not q.stdout.strip():
                return
            time.sleep(self.poll_s)
        subprocess.run(['scancel', job_id])
        raise TimeoutError(f'SLURM array {job_id} did not finish within {self.timeout_s} s; it was cancelled')


def make_executor(champsim_dir, cfg):
    kind = cfg.get('kind', 'local')
    if kind == 'slurm':
        return SlurmExecutor(champsim_dir, max_concurrent=cfg.get('max_concurrent', 100), sbatch_args=cfg.get('sbatch_args', []),
                             poll_s=cfg.get('poll_seconds', 60), timeout_s=int(cfg.get('timeout_hours', 12) * 3600))
    if kind == 'local':
        return LocalExecutor(champsim_dir, parallel=cfg.get('parallel', 4), timeout_s=int(cfg.get('timeout_hours', 4) * 3600))
    raise ValueError(f'unknown executor kind "{kind}" (use "local" or "slurm")')


# -- Fitness --------------------------------------------------------------------------------------------------------

class Evaluator:
    """Turns result files into fitness, relative to the LRU/LRU baseline of the same hierarchy."""

    def __init__(self, champsim_dir, traces, baseline_results, baseline_config):
        self.champsim_dir = os.path.abspath(champsim_dir)
        self.trace_stem, self.parse = baseline_tools(self.champsim_dir)
        self.traces = traces
        self.stems = [self.trace_stem(t) for t in traces]
        self.baseline_results = baseline_results
        self.baseline_config = baseline_config
        self.baseline = {stem: self.result_for(baseline_config, stem) for stem in self.stems}
        missing = [s for s, r in self.baseline.items() if r is None]
        if missing:
            raise FileNotFoundError(f'no {baseline_config} baseline results for: {", ".join(missing)} (looked in {baseline_results})')

    def result_for(self, config, stem):
        path = os.path.join(self.baseline_results, config, stem + '.json')
        return self.parse(path) if os.path.exists(path) else None

    def score(self, results):
        """
        results: {stem: parsed result or None}. Returns a dict with fitness (geomean speedup over the baseline),
        the worst trace, and per-trace numbers. Fitness is None unless every trace has a result.
        """
        per_trace = {}
        for stem in self.stems:
            r = results.get(stem)
            if r is None:
                continue
            base = self.baseline[stem]
            per_trace[stem] = {
                'speedup': r['ipc'] / base['ipc'],
                'ipc': r['ipc'],
                'llc_demand_mpki': r['llc_demand_mpki'],
                'l2_demand_mpki': r['l2_demand_mpki'],
                'llc_back_inval_pki': r['llc_back_inval_pki'],
                'llc_hier_queries_pki': r.get('llc_hier_queries_pki', 0.0),
            }
        complete = len(per_trace) == len(self.stems)
        speedups = [v['speedup'] for v in per_trace.values()]
        worst = min(per_trace, key=lambda s: per_trace[s]['speedup']) if per_trace else None
        return {
            'fitness': geomean(speedups) if complete else None,
            'complete': complete,
            'missing': [s for s in self.stems if s not in per_trace],
            'worst_trace': worst,
            'worst_speedup': per_trace[worst]['speedup'] if worst else None,
            'per_trace': per_trace,
        }

    def score_config(self, config):
        """Score an existing baseline configuration (e.g. the seeds) from the baseline results directory."""
        return self.score({stem: self.result_for(config, stem) for stem in self.stems})
