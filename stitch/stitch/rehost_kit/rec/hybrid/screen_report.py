#!/usr/bin/env python3
"""Summarise a swap-in screen: per rehosted function, how often it ran and whether every output
matched the original library.  screen_report.py <android.txt> <screen_dir>  -> <screen_dir>/report.json

  verdict  exact      ran, all rows identical to the original
           differs    ran, at least one row differs (first differing row kept as evidence)
           crash      the driver died while this function was swapped in
           unexercised  the corpus never called it (no evidence either way)
           fragment   not a function: a branch island / tail Ghidra split off its parent (rec/fragments.txt);
                      only reached by `b`, so it cannot be swapped alone - verified as part of the parent
"""
import glob, json, os, re, sys

ref = {}
for l in open(sys.argv[1]):
    k = ' '.join(l.split()[:3]) if ' c=' in l else l.split()[0]
    ref[k] = l.strip()
frag = {}
fp = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'fragments.txt')
if os.path.exists(fp):
    frag = dict(l.split()[:2] for l in open(fp) if l.strip() and not l.startswith('#'))
rows = []
for err in sorted(glob.glob(f'{sys.argv[2]}/*.err')):
    fn = os.path.basename(err)[:-4]
    e = open(err, errors='replace').read()
    calls = sum(int(m[1]) for m in re.finditer(rf'hybrid-count {re.escape(fn)} (\d+)', e))
    rc = int(re.search(r'rc=(\d+)', e)[1]) if re.search(r'rc=(\d+)', e) else -1
    out = [l.strip() for l in open(err[:-4] + '.out', errors='replace')]
    diff = []
    for l in out:
        k = ' '.join(l.split()[:3]) if ' c=' in l else l.split()[0]
        if k not in ref:
            continue          # input not part of the reference corpus (e.g. UB-triggering crash files)
        if ref.get(k) != l:
            diff.append((ref.get(k), l))
    complete = len(out) == len(ref) and rc == 0
    if fn in frag and calls == 0:
        v = 'fragment'
    elif rc != 0:
        v = 'crash'
    elif diff:
        v = 'differs'
    elif calls == 0:
        v = 'unexercised'
    else:
        v = 'exact'
    rows.append({'function': fn, 'verdict': v, 'calls': calls, 'rc': rc, 'rows': len(out), 'rows_differing': len(diff),
                 'complete': complete, 'parent': frag.get(fn), 'first_diff': diff[:1], 'last_row': out[-1] if out else ''})
json.dump(rows, open(f'{sys.argv[2]}/report.json', 'w'), indent=1)
from collections import Counter
print(Counter(r['verdict'] for r in rows))
for r in rows:
    if r['verdict'] in ('differs', 'crash'):
        print(f"{r['verdict']:8} {r['function']:40} calls={r['calls']:<8} rows={r['rows']} diff={r['rows_differing']} rc={r['rc']}")
