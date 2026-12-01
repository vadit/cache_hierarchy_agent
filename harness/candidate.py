"""
Candidate policies: parsing LLM responses, checking them against the interface rules of each search arm, and
writing them out as ChampSim replacement modules.

A candidate is an LLC replacement policy written as a ChampSim module (a header and a source file) whose class is
named CANDIDATE_POLICY in the LLM's response. The harness renames it to a unique class name before building, so
every candidate is its own module and binary.

The interface rules are what make the two search arms an ablation:
  - both arms may use only information local to the LLC: the set, the blocks in it, the access, and a few
    read-only geometry fields of the cache (NUM_SET, NUM_WAY, ...);
  - the hierarchy-aware arm may additionally read the upper levels through champsim::hierarchy_view;
  - the non-aware arm may not mention hierarchy_view at all.

The checks are textual (comments and string literals are stripped first). They are designed to catch an LLM
reaching for the cache internals, not to stop a determined adversary, so the policy code is also kept with every
result for inspection.
"""

import os
import re
from dataclasses import dataclass, field

PLACEHOLDER = 'CANDIDATE_POLICY'

ALLOWED_SYSTEM_INCLUDES = {
    'algorithm', 'array', 'bitset', 'cassert', 'climits', 'cmath', 'cstddef', 'cstdint', 'cstdlib', 'cstring', 'deque',
    'functional', 'iterator', 'limits', 'list', 'map', 'memory', 'numeric', 'optional', 'queue', 'random', 'set',
    'string', 'string_view', 'tuple', 'type_traits', 'unordered_map', 'unordered_set', 'utility', 'vector', 'fmt/core.h',
}
ALLOWED_LOCAL_INCLUDES = {
    'cache.h', 'modules.h', 'champsim.h', 'address.h', 'access_type.h', 'block.h',
    'msl/bits.h', 'msl/fwcounter.h', 'msl/lru_table.h', 'msl/stat_methods.h',
}
AWARE_ONLY_INCLUDES = {'hierarchy_view.h'}

# Read-only fields of the CACHE that any policy may use (geometry, name, and whether bypass is allowed)
ALLOWED_CACHE_MEMBERS = {'NUM_SET', 'NUM_WAY', 'NAME', 'OFFSET_BITS', 'bypass_allowed', 'is_inclusive', 'is_exclusive', 'inclusion'}

# Identifiers that reach cache internals, other levels, or the outside world; forbidden in both arms
FORBIDDEN_IDENTIFIERS = {
    # other levels and cache internals
    'upper_caches', 'lower_cache', 'upper_holds_block', 'upper_holds_dirty', 'upper_block_rereferenced', 'query_upper_resident',
    'query_upper_rereferenced', 'back_invalidate',
    'returns_only_to_upper_caches', 'upper_levels', 'lower_level', 'lower_translate', 'get_set_span', 'sim_stats', 'roi_stats',
    'inflight_tag_check', 'inflight_writes', 'translation_stash', 'MSHR', 'repl_module_pimpl', 'pref_module_pimpl',
    # escape hatches and I/O
    'const_cast', 'reinterpret_cast', 'asm', '__asm__', 'extern', 'friend', 'system', 'popen', 'fopen', 'freopen',
    'ifstream', 'ofstream', 'fstream', 'getenv', 'thread', 'async',
}
FORBIDDEN_MEMBER_ACCESS = re.compile(r'(?:->|\.)\s*block\b')  # the cache's block array


@dataclass
class ParsedResponse:
    idea: str = ''
    l2_policy: str = ''
    storage_bits: int = -1          # computed by the harness from the storage table (authoritative)
    storage_declared_bits: int = -1  # the model's own STORAGE_BITS total, if given (checked for consistency)
    storage_table: list = field(default_factory=list)
    header: str = ''
    source: str = ''
    errors: list = field(default_factory=list)


def strip_comments_and_strings(code):
    """Remove comments and string/char literals, keeping line structure, so checks only see real code."""
    out, i, n = [], 0, len(code)
    while i < n:
        c = code[i]
        if code.startswith('//', i):
            j = code.find('\n', i)
            i = n if j < 0 else j
        elif code.startswith('/*', i):
            j = code.find('*/', i + 2)
            chunk = code[i:(n if j < 0 else j + 2)]
            out.append('\n' * chunk.count('\n'))
            i = n if j < 0 else j + 2
        elif c in '"\'':
            # keep the include path of #include "x.h" lines intact; they are checked separately
            j = i + 1
            while j < n and code[j] != c and code[j] != '\n':
                j += 2 if code[j] == '\\' else 1
            out.append(c + c)
            i = j + 1
        else:
            out.append(c)
            i += 1
    return ''.join(out)


# -- Parsing --------------------------------------------------------------------------------------------------------

FENCE = re.compile(r'```[ \t]*([\w+#.-]*)[ \t]*\n(.*?)```', re.S)

STORAGE_FIELDS = ('name', 'entries', 'bits_per_entry', 'reads_per_access', 'writes_per_access')
MAX_STORAGE_STRUCTURES = 32


def _is_json_block(lang, body):
    return lang == 'json' or (not lang and body.lstrip()[:1] in '[{' and not re.search(r'#\s*include|\bclass\b', body))


def _row(name, entries, bits, reads, writes):
    return {'name': name, 'entries': entries, 'bits_per_entry': bits, 'bits': entries * bits,
            'reads_per_access': float(reads), 'writes_per_access': float(writes)}


def seed_storage(module, num_set=2048, num_way=16):
    """Hardware storage of the seed policies, in the same table format the candidates declare, for the cost analysis.

    These describe a hardware implementation, not ChampSim's software one (which keeps e.g. 64-bit timestamps for LRU
    and full addresses in the SHiP sampler). SHiP follows ChampSim's parameters: 1 in 8 sets sampled at 2048 sets
    (msl::get_sample_rate), 16K-entry 3-bit SHCT, 14-bit signatures; the sampler tag is taken as 16 partial bits.
    """
    blocks = num_set * num_way
    way_bits = max(1, (num_way - 1).bit_length())
    if module == 'lru':
        return [_row('LRU stack position per block', blocks, way_bits, 1, 1)]
    if module == 'srrip':
        return [_row('RRPV per block', blocks, 2, 1, 1)]
    if module == 'ship':
        sampled = num_set // 8 * num_way
        return [_row('RRPV per block', blocks, 2, 1, 1),
                _row('Sampler (valid, used, 16-bit tag, 14-bit signature, LRU)', sampled, 1 + 1 + 16 + 14 + way_bits, 0.125, 0.125),
                _row('SHCT (3-bit counters)', 16384, 3, 1, 0.1)]
    return []


def parse_storage_table(body):
    """Validate the JSON storage table. Returns (normalised rows, total bits, errors).

    Each row is one hardware structure: entries x bits_per_entry bits, read and written on average reads_per_access /
    writes_per_access times per LLC access. The rows are what the post-hoc CACTI cost analysis consumes, so the total
    the harness computes from them is the authoritative storage figure.
    """
    import json
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        return [], -1, [f'the STORAGE table is not valid JSON ({e.msg} at line {e.lineno})']
    if isinstance(data, dict) and isinstance(data.get('structures'), list):
        data = data['structures']
    if not isinstance(data, list) or not data:
        return [], -1, ['the STORAGE table must be a non-empty JSON list of structures']
    if len(data) > MAX_STORAGE_STRUCTURES:
        return [], -1, [f'the STORAGE table lists {len(data)} structures; at most {MAX_STORAGE_STRUCTURES} are allowed']
    rows, errors, total = [], [], 0
    for i, r in enumerate(data):
        where = f'STORAGE entry {i + 1}'
        if not isinstance(r, dict):
            errors.append(f'{where} is not a JSON object')
            continue
        missing = [k for k in STORAGE_FIELDS if k not in r]
        if missing:
            errors.append(f'{where} is missing {", ".join(missing)}')
            continue
        name = str(r['name']).strip()
        ints = {}
        for k in ('entries', 'bits_per_entry'):
            v = r[k]
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                errors.append(f'{where} ({name}): {k} must be a positive integer literal, got {v!r}')
            ints[k] = v
        rates = {}
        for k in ('reads_per_access', 'writes_per_access'):
            v = r[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0 or v > 1024:
                errors.append(f'{where} ({name}): {k} must be a number between 0 and 1024, got {v!r}')
            rates[k] = v
        if not name:
            errors.append(f'{where}: name is empty')
        if isinstance(ints['bits_per_entry'], int) and ints['bits_per_entry'] > 4096:
            errors.append(f'{where} ({name}): bits_per_entry {ints["bits_per_entry"]} is implausibly large; split it up')
        if errors:
            continue
        bits = ints['entries'] * ints['bits_per_entry']
        total += bits
        rows.append({'name': name, 'entries': ints['entries'], 'bits_per_entry': ints['bits_per_entry'], 'bits': bits,
                     'reads_per_access': float(rates['reads_per_access']),
                     'writes_per_access': float(rates['writes_per_access'])})
    if errors:
        return [], -1, errors
    return rows, total, []


def parse_response(text):
    """Extract the metadata fields and the two code files from an LLM response."""
    p = ParsedResponse()

    m = re.search(r'^\s*\**IDEA\**\s*:\s*\**\s*(.+?)(?=^\s*\**(?:L2_POLICY|STORAGE_BITS)\b|```|\Z)', text, re.S | re.M | re.I)
    p.idea = ' '.join(m.group(1).split()).strip('* ') if m else ''
    m = re.search(r'^\s*\**L2_POLICY\**\s*:\s*\**\s*`?(\w+)`?', text, re.M | re.I)
    p.l2_policy = m.group(1).lower() if m else ''
    m = re.search(r'^\s*\**STORAGE_BITS\**\s*:\s*\**\s*`?([\d,_ ]+)', text, re.M | re.I)
    if m:
        digits = re.sub(r'[,_ ]', '', m.group(1))
        p.storage_declared_bits = int(digits) if digits else -1

    blocks = [(lang.lower(), body) for lang, body in FENCE.findall(text)]
    json_blocks = [body for lang, body in blocks if _is_json_block(lang, body)]
    blocks = [(lang, body) for lang, body in blocks if not _is_json_block(lang, body)]
    if json_blocks:
        p.storage_table, p.storage_bits, errs = parse_storage_table(json_blocks[0])
        p.errors.extend(errs)
    else:
        p.errors.append('missing the STORAGE table (a ```json block listing every added hardware structure)')
    if p.storage_bits >= 0 and p.storage_declared_bits >= 0 and p.storage_declared_bits != p.storage_bits:
        p.errors.append(f'STORAGE_BITS says {p.storage_declared_bits} but the STORAGE table adds up to {p.storage_bits} bits '
                        '(entries x bits_per_entry summed over all rows); make them agree')
    for _, body in blocks:
        first = body.lstrip().splitlines()[0] if body.strip() else ''
        named = re.match(r'\s*//\s*FILE\s*:\s*(\S+)', first, re.I)
        name = named.group(1) if named else ''
        if named:
            body = body.split('\n', 1)[1] if '\n' in body.lstrip() else ''
            body = body if not body.lstrip().lower().startswith('// file') else body
        if name.endswith(('.h', '.hpp')) or (not name and re.search(r'#\s*ifndef|#\s*pragma\s+once', body) and '::' + PLACEHOLDER + '(' not in body):
            p.header = p.header or body
        elif name.endswith(('.cc', '.cpp')) or (not name and re.search(r'\b\w+::\w+\s*\(', body)):
            p.source = p.source or body

    if not p.header:
        p.errors.append('missing the header file (a ```cpp block starting with // FILE: CANDIDATE_POLICY.h)')
    if not p.source:
        p.errors.append('missing the source file (a ```cpp block starting with // FILE: CANDIDATE_POLICY.cc)')
    if not p.idea:
        p.errors.append('missing the IDEA: line')
    return p


# -- Static checks --------------------------------------------------------------------------------------------------

def check_policy(header, source, arm, storage_bits, budget_bits, l2_policy, allowed_l2):
    """
    Return a list of rule violations (empty if the candidate is acceptable).

    arm: 'aware' (may use champsim::hierarchy_view) or 'unaware' (may not).
    """
    violations = []
    files = {'header': header, 'source': source}

    for label, code in files.items():
        for inc in re.findall(r'#\s*include\s*([<"][^>"]+[>"])', code):
            name = inc[1:-1]
            if inc.startswith('<'):
                ok = name in ALLOWED_SYSTEM_INCLUDES
            else:
                ok = name in ALLOWED_LOCAL_INCLUDES or name in (PLACEHOLDER + '.h',) or (arm == 'aware' and name in AWARE_ONLY_INCLUDES)
            if not ok:
                hint = ' (hierarchy_view is only available to the hierarchy-aware search)' if name in AWARE_ONLY_INCLUDES else ''
                violations.append(f'{label}: #include {inc} is not allowed{hint}')

    code = strip_comments_and_strings(header) + '\n' + strip_comments_and_strings(source)
    no_pp = '\n'.join(line for line in code.splitlines() if not line.lstrip().startswith('#'))

    if re.search(r'#\s*define\s+(private|public|protected|class|struct)\b', code) or re.search(r'#\s*pragma\b(?!\s+once)', code):
        violations.append('redefining keywords and #pragma (other than #pragma once) are not allowed')

    for ident in sorted(FORBIDDEN_IDENTIFIERS):
        if re.search(rf'\b{re.escape(ident)}\b', no_pp):
            violations.append(f'`{ident}` is not allowed (cache internals, other levels, or I/O)')
    if FORBIDDEN_MEMBER_ACCESS.search(no_pp):
        violations.append("the cache's block array may not be accessed; use the `current_set` passed to find_victim")

    if arm != 'aware' and re.search(r'\bhierarchy_view\b', no_pp):
        violations.append('`hierarchy_view` is only available to the hierarchy-aware search')

    # Accesses through the cache pointer: only read-only geometry fields
    for name in re.findall(r'\b(?:intern_|cache)\s*->\s*(\w+)', no_pp):
        if name not in ALLOWED_CACHE_MEMBERS:
            violations.append(f'`->{name}` on the cache is not allowed; only {", ".join(sorted(ALLOWED_CACHE_MEMBERS))} may be read')

    # The cache pointer may not be copied, aliased, or passed anywhere except the base class and a hierarchy_view
    view_names = set(re.findall(r'\bhierarchy_view\s+(\w+)', no_pp)) if arm == 'aware' else set()
    allowed_ctx = [
        r'CACHE\s*\*\s*(?:const\s+)?cache\b',                               # the constructor parameter
        r'\breplacement\s*[({]\s*cache\s*[)}]',                             # base class initialisation
        rf'\b{PLACEHOLDER}\s*[({{]\s*cache\s*[,)}}]',                     # delegating constructor
    ]
    if arm == 'aware':
        allowed_ctx.append(r'\bhierarchy_view\s*[({]\s*(?:cache|intern_)\s*[)}]')
        for v in view_names:
            allowed_ctx.append(rf'\b{re.escape(v)}\s*[({{]\s*(?:cache|intern_)\s*[)}}]')
    masked = no_pp
    for pat in allowed_ctx:
        masked = re.sub(pat, ' ', masked)
    masked = re.sub(r'\b(?:intern_|cache)\s*->\s*\w+', ' ', masked)
    masked = re.sub(r'\bthis\s*->\s*', '', masked)
    for m in re.finditer(r'\b(intern_|cache)\b', masked):
        line = masked[:m.start()].count('\n') + 1
        violations.append(f'the cache pointer `{m.group(1)}` may only be used to read {", ".join(sorted(ALLOWED_CACHE_MEMBERS))}'
                          f'{" or to construct a hierarchy_view" if arm == "aware" else ""} (near line {line} of the combined files)')
        break
    for m in re.finditer(r'\bCACHE\s*[*&]\s*(\w+)', no_pp):
        if m.group(1) != 'cache':
            violations.append(f'declaring another CACHE pointer or reference (`{m.group(1)}`) is not allowed')
            break

    if not re.search(rf'\b(?:class|struct)\s+{PLACEHOLDER}\b', code):
        violations.append(f'the policy class must be named {PLACEHOLDER}')
    if not re.search(r'\bfind_victim\s*\(', code):
        violations.append('the policy must define find_victim')
    if not re.search(r'\bupdate_replacement_state\s*\(', code):
        violations.append('the policy must define update_replacement_state')
    if not re.search(r'\breplacement_cache_fill\s*\(', code):
        violations.append('the policy must define replacement_cache_fill (ChampSim does not call update_replacement_state on fills '
                          'for policies without it, so insertion code placed there never runs)')

    if storage_bits < 0:
        violations.append('the storage table was not declared')
    elif budget_bits and storage_bits > budget_bits:
        violations.append(f'declared storage of {storage_bits} bits exceeds the budget of {budget_bits} bits ({budget_bits // 8192} KiB)')

    if l2_policy not in allowed_l2:
        violations.append(f'L2_POLICY must be one of {", ".join(allowed_l2)} (got "{l2_policy or "nothing"}")')

    return violations


# -- Writing modules --------------------------------------------------------------------------------------------------

def rename(code, class_name):
    """Replace the placeholder (also as a prefix, e.g. CANDIDATE_POLICY_helper) with the candidate's class name."""
    return re.sub(rf'\b{PLACEHOLDER}(?=\b|_)', class_name, code)


def unique_header_guard(header, class_name):
    """
    Give the header a guard unique to this candidate. The generated ChampSim environment includes the headers of
    every module a configuration uses in one translation unit, so a guard copied from a parent (e.g.
    REPLACEMENT_SRRIP_H with SRRIP at the L2) would silently drop the candidate's declarations.
    """
    guard = f'{class_name.upper()}_H'
    m = re.search(r'#\s*ifndef\s+(\w+)\s*\n\s*#\s*define\s+\1\b', header)
    if m:
        return re.sub(rf'\b{re.escape(m.group(1))}\b', guard, header)
    if re.search(r'#\s*pragma\s+once', header):
        return header
    return f'#ifndef {guard}\n#define {guard}\n{header}\n#endif\n'


def write_module(module_root, class_name, header, source):
    """Write a ChampSim replacement module directory: <module_root>/<class_name>/<class_name>.{h,cc}."""
    path = os.path.join(module_root, class_name)
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, f'{class_name}.h'), 'w') as f:
        f.write(unique_header_guard(rename(header, class_name), class_name))
    with open(os.path.join(path, f'{class_name}.cc'), 'w') as f:
        f.write(rename(source, class_name))
    return path


def load_seed(champsim_dir, module):
    """
    Load one of the repository's replacement policies as a seed, with its class renamed to the placeholder.
    Identifiers prefixed with the policy name (e.g. srrip_set_helper) are renamed too, so they cannot clash with the
    repository module at link time.
    """
    d = os.path.join(champsim_dir, 'replacement', module)
    with open(os.path.join(d, f'{module}.h')) as f:
        header = f.read()
    with open(os.path.join(d, f'{module}.cc')) as f:
        source = f.read()

    def conv(code):
        code = code.replace(f'"{module}.h"', f'"{PLACEHOLDER}.h"')
        code = re.sub(rf'\b{re.escape(module)}(?=\b|_)', PLACEHOLDER, code)
        code = re.sub(rf'\b{re.escape(module.upper())}_H\b', f'{PLACEHOLDER}_H', code)
        return code

    return conv(header), conv(source)
