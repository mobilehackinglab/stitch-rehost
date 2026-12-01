#!/usr/bin/env python3
"""Tune a STITCH harness's input generators against the rebuilt library itself.

`stitch infer` writes each generator from a description of the format; nothing checks that the
library accepts what it emits (an APE generator whose files sniff as APE but yield no track fuzzes
only the header check). This runs every generator's samples through a driver built on the packaged
rehost, and while too few are accepted asks the LLM for a corrected generator, showing it the
acceptance results and the head of sample files the library does accept.

usage: gen_tune.py <rehost_dir> <stitch_project_dir> <harness> --driver <driver.c> --accept <regex>
                   [--seeds <dir of accepted files>] [--rounds 3] [--budget 4] [--target 0.7] [--env K=V ...]
                   [--hex-bytes 256] [--hex-seeds 3]
  driver.c   built as: clang -DREHOST -I<src> driver.c librehosted.a; run as `driver <file>`; its stdout is
             matched against --accept (e.g. 'tracks [1-9]') to decide whether the file was accepted
The harness.json is updated in place (previous version kept as harness.json.pretune).
"""
import argparse, json, os, re, shutil, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm import LLM

ap = argparse.ArgumentParser()
ap.add_argument('rehost'); ap.add_argument('project'); ap.add_argument('harness')
ap.add_argument('--driver', required=True); ap.add_argument('--accept', required=True)
ap.add_argument('--seeds'); ap.add_argument('--rounds', type=int, default=3)
ap.add_argument('--budget', type=float, default=4.0); ap.add_argument('--target', type=float, default=0.7)
ap.add_argument('--env', action='append', default=[])
ap.add_argument('--hex-bytes', type=int, default=256, help='bytes of each accepted seed shown to the LLM')
ap.add_argument('--hex-seeds', type=int, default=3)
a = ap.parse_args()
R, DRV = os.path.abspath(a.rehost), os.path.abspath(a.driver)
HJ = os.path.join(a.project, 'harnesses', a.harness, 'harness.json')
W = os.path.join(R, 'gen_tune'); os.makedirs(W, exist_ok=True)
N = 40
note = json.load(open(f'{R}/rehost.json')).get('harness_note', '')
llm = LLM(os.path.join(R, 'rec', 'llm_cache'), a.budget + 1e9)   # this tool keeps its own budget below
spent0 = llm.spent()
envs = [x for e in a.env for x in ('-e', e)]


def docker(mounts, script):
    cmd = ['docker', 'run', '--rm', '--platform', 'linux/amd64'] + envs
    for h, c in mounts:
        cmd += ['-v', f'{h}:{c}']
    return subprocess.run(cmd + ['stitch_base', 'bash', '-c', script], capture_output=True, text=True).stdout


def build_driver():
    out = docker([(f'{R}/src', '/s:ro'), (DRV, '/d/driver.c:ro'), (W, '/w')], '''
      cp -r /s /tmp/b; cd /tmp/b; CFLAGS="-O1 -g" make -s -j8 CC=clang-17 librehosted.a 2>&1 | grep " error" | head -3
      flags=""; grep -qE "u(cnv|csdet)_[a-zA-Z]+_android *\\(" f_*.c && flags="-licui18n -licuuc"
      clang-17 -O1 -g -DREHOST -D_LARGEFILE64_SOURCE -I. /d/driver.c librehosted.a -o /w/driver -lm -lpthread $flags && echo BUILT''')
    if 'BUILT' not in out:
        sys.exit('driver build failed:\n' + out)


def run_dir(d):
    """file -> first lines of the driver's stdout"""
    out = docker([(W, '/w:ro'), (d, '/c:ro')], '''cd /c; for f in $(ls | sort); do echo "## $f"; timeout 20 /w/driver $f 2>/dev/null | head -4; echo "## rc=$?"; done''')
    res, cur = {}, None
    for l in out.splitlines():
        if l.startswith('## rc='):
            res[cur].append(l[3:]); cur = None
        elif l.startswith('## '):
            cur = l[3:]; res[cur] = []
        elif cur:
            res[cur].append(l)
    return res


def samples(code, d):
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    ns = {}
    exec(code, ns)
    for seed in range(N):
        b = ns['generate'](seed)
        if isinstance(b, str):
            b = b.encode('latin-1', 'replace')
        if not isinstance(b, (bytes, bytearray)) or len(b) > 4096:
            raise ValueError(f'generate({seed}) must return at most 4096 bytes')
        open(f'{d}/s{seed:03d}.bin', 'wb').write(bytes(b))


def measure(code, d):
    samples(code, d)
    res = run_dir(d)
    ok = [f for f, ls in res.items() if re.search(a.accept, '\n'.join(ls))]
    return len(ok) / max(len(res), 1), res


def hexdump(b, n=256):
    return '\n'.join(f'{i:04x}  ' + ' '.join(f'{x:02x}' for x in b[i:i + 16]) for i in range(0, min(len(b), n), 16))


SYSTEM = ('You fix Python input generators for a fuzzer. The script must define generate(seed: int) -> bytes, be '
          'deterministic per seed, use only the standard library, do no I/O, return at most 4096 bytes, and emit '
          'structurally VALID files that the target library fully accepts (vary the optional features across seeds; '
          'never emit deliberately malformed data). Reply with the complete Python script only, no prose, no code fences.')

build_driver()
good = ''
if a.seeds:
    res = run_dir(os.path.abspath(a.seeds))
    acc = [f for f, ls in res.items() if re.search(a.accept, '\n'.join(ls))]
    for f in sorted(acc, key=lambda f: os.path.getsize(os.path.join(a.seeds, f)))[:a.hex_seeds]:
        b = open(os.path.join(a.seeds, f), 'rb').read()
        good += f'\nAccepted file {f} ({len(b)} bytes), driver output: {" | ".join(res[f][:3])}\n{hexdump(b, a.hex_bytes)}\n'
    print(f'seeds: {len(acc)}/{len(res)} accepted by the rebuilt library')

h = json.load(open(HJ))
changed = False
for g in h['generators']:
    dt, code = g['data_type'], g['generator']
    tag = re.sub(r'[^A-Za-z0-9]+', '_', dt)
    try:
        rate, res = measure(code, f'{W}/{tag}_0')
    except Exception as e:
        print(f'{dt}: generator failed ({e}); skipped'); continue
    print(f'{dt}: {rate:.0%} accepted')
    # a generator for some other parameter (a metadata string, ...) is never a file image: leave it
    low = dt.lower()
    if any(k in low for k in ('string', 'meta', 'text')) or not any(
            k in low for k in ('file', 'image', 'media', 'container', 'audio', 'video', 'stream', 'bytes', 'data')):
        continue
    best, best_rate = code, rate
    cur, cur_rate = code, rate          # each round starts from the latest attempt and what the library said about it
    for rnd in range(1, a.rounds + 1):
        if best_rate >= a.target or llm.spent() - spent0 >= a.budget:
            break
        tally = {}
        for ls in res.values():
            k = ' | '.join(ls[1:2] + ls[-1:]) if ls else 'no output'
            tally[k] = tally.get(k, 0) + 1
        user = (f'Target library and input format:\n{note}\n\n'
                f'The generator below (attempt {rnd}) was run for seeds 0..{N - 1}; the library accepted {cur_rate:.0%} of its '
                f'files (accepted = driver output matches /{a.accept}/). Driver output per file, grouped:\n'
                + '\n'.join(f'  {n:3d} x  {k}' for k, n in sorted(tally.items(), key=lambda kv: -kv[1])[:12])
                + ('\n\nFiles the library DOES accept (hex of the first bytes). Reproduce their exact layout (field order, '
                   'sizes, endianness) first, then vary values:' + good if good else '')
                + f'\n\nRewrite the generator so that nearly every file is accepted and yields readable tracks/items, '
                  f'while still varying sizes, counts and optional fields.\n\nCurrent generator:\n{cur}')
        new = llm.chat(f'gen_tune:{dt}:{rnd}', SYSTEM, user, effort='medium')
        new = re.sub(r'^```(?:python)?\n|\n```\s*$', '', new.strip())
        try:
            r2, res2 = measure(new, f'{W}/{tag}_{rnd}')
        except Exception as e:
            print(f'  round {rnd}: generator invalid ({type(e).__name__}: {e})'); continue
        print(f'  round {rnd}: {r2:.0%} accepted  (spent ${llm.spent() - spent0:.2f})')
        cur, cur_rate, res = new, r2, res2
        if r2 > best_rate:
            best, best_rate = new, r2
    if best is not code:
        g['generator'] = best; changed = True
        print(f'{dt}: {rate:.0%} -> {best_rate:.0%}')
if changed:
    if not os.path.exists(HJ + '.pretune'):
        shutil.copy(HJ, HJ + '.pretune')
    json.dump(h, open(HJ, 'w'), indent=2)
    print('updated', HJ)
