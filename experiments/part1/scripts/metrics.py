#!/usr/bin/env python3
"""Collect per-run metrics for the blog charts into work/blog/data/metrics.json.

For every run directory out/<cfg>/<fuzzer>/r<N>:
  - time series (seconds since start, executions, coverage-in-own-units, corpus, objectives)
      STITCH:    LibAFL [UserStats]/[Testcase] lines in fuzzer.log (edges = SanCov edges)
      libFuzzer: fork-mode status lines in lf.log (#execs cov: ft: corp: exec/s: time:)
  - final: executions, exec/s, corpus size, objectives / crash files
  - triage/triage.tsv: reproducible crashes and their buckets
  - cov/summary.json: library lines/functions covered (same llvm-cov procedure for both)
"""
import glob, json, os, re, sys

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(W, 'blog', 'data')
os.makedirs(OUT, exist_ok=True)

ST = re.compile(r'^(\d+)\.\d+s \[(?:UserStats|Testcase|Objective|Client Heartbeat) #0\] run time: (\d+)h-(\d+)m-(\d+)s, '
                r'clients: 1, corpus: (\d+), objectives: (\d+), executions: (\d+), exec/sec: ([\d.]+)(?:, edges: (\d+)/(\d+))?')
LF = re.compile(r'^#(\d+): cov: (\d+) ft: (\d+) corp: (\d+) exec/s: (\d+) oom/timeout/crash: (\d+)/(\d+)/(\d+) time: (\d+)s')


def stitch_series(path):
    pts, edges_total = [], None
    last_edges = 0
    for line in open(path, errors='replace'):
        m = ST.match(line)
        if not m:
            continue
        t = int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4])
        if m[9]:
            last_edges = int(m[9]); edges_total = int(m[10])
        pts.append({'t': t, 'execs': int(m[7]), 'cov': last_edges, 'corpus': int(m[5]), 'obj': int(m[6])})
    return pts, edges_total


def lf_series(path):
    pts = []
    for line in open(path, errors='replace'):
        m = LF.match(line)
        if m:
            pts.append({'t': int(m[9]), 'execs': int(m[1]), 'cov': int(m[2]), 'ft': int(m[3]),
                        'corpus': int(m[4]), 'obj': int(m[6]) + int(m[7]) + int(m[8])})
    return pts


def thin(pts, n=120):
    if len(pts) <= n:
        return pts
    step = len(pts) / n
    return [pts[int(i * step)] for i in range(n)] + [pts[-1]]


def triage(d):
    p = os.path.join(d, 'triage', 'triage.tsv')
    if not os.path.exists(p):
        return None
    rows = [l.rstrip('\n').split('\t') for l in list(open(p))[1:]]
    rows = [r + [''] * (6 - len(r)) for r in rows]
    repro = [r for r in rows if r[1].startswith('3/')]
    buckets = {}
    for r in repro:
        key = (r[2], r[3].split(';')[0] if r[3] else r[5])
        buckets.setdefault(' | '.join(key), []).append(r[0])
    return {'crashes': len(rows), 'repro': len(repro), 'flaky': sum(1 for r in rows if r[1][0] not in '03'),
            'buckets': {k: len(v) for k, v in buckets.items()}, 'examples': {k: v[0] for k, v in buckets.items()}}


done = set()
for lg in glob.glob(os.path.join(W, 'logs', 'jobs*.log')):
    for line in open(lg, errors='replace'):
        m = re.search(r'done stitch (\S+) r(\d)', line) or re.search(r'done lf (\S+) (\S+) r(\d)', line)
        if m and line.find('done stitch') >= 0:
            done.add((m[1], 'stitch', int(m[2])))
        elif m:
            done.add((m[1], 'lf_' + m[2], int(m[3])))
runs = []
for d in sorted(glob.glob(os.path.join(W, 'out', '*', '*', 'r[0-9]'))):
    cfg = d.split('/')[-3]; fz = d.split('/')[-2]; rep = int(d[-1])
    if cfg.startswith('_'):
        continue
    rec = {'cfg': cfg, 'target': cfg.split('_')[0], 'version': cfg.split('_')[1], 'fuzzer': fz, 'rep': rep}
    if fz == 'stitch':
        if not os.path.exists(os.path.join(d, 'fuzzer.log')):
            continue
        pts, total = stitch_series(os.path.join(d, 'fuzzer.log'))
        rec['edges_total'] = total
        rec['crash_files'] = len(glob.glob(os.path.join(d, 'crashes', 'graph_*')))
    else:
        if not os.path.exists(os.path.join(d, 'lf.log')):
            continue
        pts = lf_series(os.path.join(d, 'lf.log'))
        rec['crash_files'] = len(glob.glob(os.path.join(d, 'crashes', '*')))
    if not pts:
        continue
    last = pts[-1]
    rec.update({'duration': last['t'], 'execs': last['execs'], 'exec_per_s': last['execs'] / max(last['t'], 1),
                'corpus': last['corpus'], 'cov_own': last['cov'], 'series': thin(pts),
                'finished': (cfg, fz, rep) in done and last['t'] >= 1800})
    rec['triage'] = triage(d)
    cs = os.path.join(d, 'cov', 'summary.json')
    rec['libcov'] = json.load(open(cs)) if os.path.exists(cs) else None
    runs.append(rec)

json.dump(runs, open(os.path.join(OUT, 'metrics.json'), 'w'))
print(f'{len(runs)} runs ({sum(r["finished"] for r in runs)} finished); '
      f'{sum(1 for r in runs if r["triage"])} triaged, {sum(1 for r in runs if r["libcov"])} with coverage')
for r in runs:
    if r['finished']:
        t = r['triage'] or {}
        print(f"{r['cfg']:16} {r['fuzzer']:22} r{r['rep']} execs={r['execs']:>10} e/s={r['exec_per_s']:9.1f} "
              f"corpus={r['corpus']:5} cov_own={r['cov_own']:6} crashes={r['crash_files']:4} "
              f"repro={t.get('repro', '-')} lib={(r['libcov'] or {}).get('lines_covered', '-')}")
