#!/usr/bin/env python3
"""JPEG-only closure over Ghidra's call graph, then split into generated vs hand-ported.

usage: closure.py <export_dir> <closure_out> <skip_out>
Stops at the non-JPEG decoders (BMP/GIF/WBMP/PNG/TIFF/DNG), ICC transform and the
mid-point file cache; marks functions whose decompilation still contains NEON or
partial-register pseudo-syntax (or failed) as 'skip' = needs a manual port.
"""
import collections, re, sys

exp, closure_out, skip_out = sys.argv[1:4]
import json, os
# entry points / stop set come from <project>/rehost.json (stitch rehost init --entries/--stop)
_cfg = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'rehost.json')))
ENTRIES = _cfg['entries']
STOP = set(_cfg.get('stop', []))

graph = collections.defaultdict(set)
for line in open(f'{exp}/callgraph.tsv'):
    a, b = line.rstrip('\n').split('\t')
    graph[a].add(b)
info = {}
for line in list(open(f'{exp}/functions.tsv'))[1:]:
    name, entry, size, status = line.rstrip('\n').split('\t')
    info[name] = (entry, int(size), status)

src = {}
for name, (entry, _, status) in info.items():
    if status == 'ok':
        src[name] = open(f'{exp}/funcs/{name}@{entry}.c').read()

# follow calls, pointer-table edges and plain name references in the decompiled text
# ('*' = the whole library, for small targets whose entry points are reached through vtables)
seen, work = set(), (list(info) if '*' in ENTRIES else list(ENTRIES))
while work:
    f = work.pop()
    if f in seen or f in STOP or f not in info or any(f.startswith(p) for p in _cfg.get('stop_prefixes', [])):
        continue
    seen.add(f)
    work += graph[f]
    if f in src:
        work += [w for w in set(re.findall(r'\b[A-Za-z_]\w*\b', src[f])) if w in info]

HARD = re.compile(r'\._\d+_\d+_|NEON_\w+|halt_baddata')
import os
manual = set(open(os.path.join(os.path.dirname(__file__), 'manual_skip.txt')).read().split())
override = os.path.join(os.path.dirname(__file__), 'override')
skip = sorted(f for f in seen if (info[f][2] != 'ok' or HARD.search(src.get(f, '')) or f in manual)
              and not os.path.exists(os.path.join(override, f + '.c')))
open(closure_out, 'w').write('\n'.join(sorted(seen)) + '\n')
open(skip_out, 'w').write('\n'.join(skip) + '\n')
print(f'closure {len(seen)} functions ({sum(info[f][1] for f in seen)} bytes); '
      f'{len(skip)} need manual ports ({sum(info[f][1] for f in skip)} bytes)')
