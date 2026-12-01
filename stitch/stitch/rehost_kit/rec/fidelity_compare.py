#!/usr/bin/env python3
"""Compare the differential driver's output: original (Android) vs rehosted (Linux).

usage: fidelity_compare.py android.txt linux.txt
A row is (file, color format, sample size) -> (type, w, h, ret, hash of the whole output buffer).
Prints per-file agreement and writes fidelity/compare.json.
"""
import collections, json, os, re, sys

def load(path):
    rows, crashed = {}, set()
    for line in open(path, errors='replace'):
        p = line.split()
        if len(p) >= 2 and p[1] == 'CRASH':
            crashed.add(p[0]); continue
        m = re.match(r'(\S+) c=(\d+) s=(\d+) (.*)', line.strip())
        if m:
            rows[(m[1], m[2], m[3])] = m[4]
        elif len(p) >= 2 and p[1] == 'info':
            rows[(p[0], 'info', '')] = ' '.join(p[2:])
    return rows, crashed

a, _ = load(sys.argv[1])
l, crashed = load(sys.argv[2])
files = sorted({k[0] for k in a})
per_file = {}
for f in files:
    keys = [k for k in a if k[0] == f]
    same = sum(1 for k in keys if l.get(k) == a[k])
    per_file[f] = {'rows': len(keys), 'identical': same, 'crashed': f in crashed}
n_rows = sum(v['rows'] for v in per_file.values())
n_same = sum(v['identical'] for v in per_file.values())
full = sum(1 for v in per_file.values() if v['identical'] == v['rows'])
print(f'files: {len(files)}  bit-identical files: {full}  rows identical: {n_same}/{n_rows} '
      f'({100 * n_same / max(n_rows, 1):.1f}%)  rehosted crashes: {len(crashed)}')
diff = collections.Counter()
for k, v in a.items():
    if l.get(k) != v:
        diff['missing' if k not in l else ('ret differs' if l[k].split('hash=')[0] != v.split('hash=')[0] else 'pixels differ')] += 1
print('differences:', dict(diff))
out = os.path.join(os.path.dirname(os.path.abspath(sys.argv[2])), 'compare.json')
json.dump({'files': len(files), 'bit_identical_files': full, 'rows': n_rows, 'rows_identical': n_same,
           'rehosted_crashes': sorted(crashed), 'differences': dict(diff), 'per_file': per_file},
          open(out, 'w'), indent=1)
