"""
Run configuration, loaded from a TOML file (Python 3.11+ has tomllib built in).

Paths in the file are relative to the repository root (the directory containing harness/).
"""

import os
import re
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEFAULTS = {
    'arm': 'aware',
    'seed': 1,
    'mode': 'inclusive',
    'champsim': 'ChampSim_CacheHierarchy',
    'runs_dir': 'runs',
    'warmup': 50_000_000,
    'sim': 100_000_000,
    'llm': {
        'model': 'protected.gemini-2.5-flash-lite',
        'analyzer_model': '',        # empty: same model
        'temperature': 0.8,
        'max_output_tokens': 32000,  # reasoning tokens count toward this; too low and the code gets cut off
        'reasoning_effort': '',      # '', 'low', 'medium' or 'high'; sent only when set
        'timeout_seconds': 600,
        'budget_calls': 0,           # 0: unlimited (whole run, across resumes)
        'budget_tokens': 0,
        'analyze': True,
    },
    'search': {
        'generations': 8,
        'candidates_per_generation': 8,
        'crossover_probability': 0.25,
        'elite_probability': 0.5,
        'elite_size': 3,
        'history_size': 12,
        'static_repairs': 1,
        'build_repairs': 2,
        'storage_budget_kib': 32,
        'l2_policies': ['lru', 'srrip'],
    },
    'executor': {
        'kind': 'local',             # local | slurm
        'parallel': 4,               # local only
        'max_concurrent': 100,       # slurm only
        'sbatch_args': [],
        'poll_seconds': 60,
        'timeout_hours': 12,
        'build_jobs': 8,
        'build_prefix': '',          # e.g. "srun -c 8 --mem=16G -t 01:00:00" to compile on a compute node
    },
    'seeds': {},                     # policy module -> baseline configuration with its results
    'evaluate': {'compare': []},     # baseline configurations to compare against on the held-out traces
}

REQUIRED = ['name', 'base_config', 'baseline_results', 'baseline_config', 'search_traces']


def _merge(defaults, values):
    out = dict(defaults)
    for k, v in values.items():
        out[k] = _merge(defaults[k], v) if isinstance(v, dict) and isinstance(defaults.get(k), dict) else v
    return out


def load(path):
    with open(path, 'rb') as f:
        values = tomllib.load(f)
    cfg = _merge(DEFAULTS, values)

    missing = [k for k in REQUIRED if k not in cfg]
    if missing:
        raise ValueError(f'{path}: missing required keys: {", ".join(missing)}')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', cfg['name']):
        raise ValueError(f'{path}: name must be letters, digits and underscores, starting with a letter (it becomes part of C++ class names)')
    if cfg['arm'] not in ('aware', 'unaware'):
        raise ValueError(f'{path}: arm must be "aware" or "unaware"')
    if cfg['mode'] not in ('inclusive', 'non-inclusive'):
        raise ValueError(f'{path}: mode must be "inclusive" or "non-inclusive"')
    if not cfg['seeds']:
        raise ValueError(f'{path}: [seeds] must map at least one policy module to its baseline configuration')

    for key in ('champsim', 'runs_dir', 'base_config', 'baseline_results', 'search_traces'):
        cfg[key] = resolve(cfg[key])
    if cfg.get('heldout_traces'):
        cfg['heldout_traces'] = resolve(cfg['heldout_traces'])
    cfg['run_dir'] = os.path.join(cfg['runs_dir'], cfg['name'])
    cfg['config_path'] = os.path.abspath(path)
    return cfg


def resolve(p):
    return p if os.path.isabs(p) else os.path.normpath(os.path.join(REPO, p))
