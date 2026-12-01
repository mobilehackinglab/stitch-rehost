#!/usr/bin/env python3
"""Bucket every reproducing crash by (cfg, fuzzer, kind, crash site, free site).

Reads the ASan logs triage saved for reproducing crashes (out/*/*/r*/triage/*.log).
Crash site = first frame in library code; free site = first frame of the 'freed by'
stack that is library code or a STITCH shim (exec_shim_N = endpoint N, i.e. the
harness freed it). Writes blog/data/buckets.json and prints a table for review.
"""
import glob, json, os, re, collections

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRAME = re.compile(r'^\s+#(\d+) 0x[0-9a-f]+ in (.+) (\S+)$')
LIBRARY = re.compile(r'(src/lib_json|include/json|/fuzz/src/|/src/b/|/src/t/|src/lottie|src/vector|src/binding|inc/|\.c:\d)')
SKIP = re.compile(r'operator (new|delete)|__asan|__interceptor|__sanitizer|malloc|calloc|realloc|^free$|libc_start|_start$|'
                  r'STITCH_INVOKE_SHIM|stitch_core|libafl|LLVMFuzzer|fuzzer::|std::|__gnu_cxx|__cxx|pthread_kill|^raise$|^gsignal$|^abort$|strlen|memcpy|memmove|memset|strcmp')


def frames(block):
    out = []
    for line in block.split('\n'):
        m = FRAME.match(re.sub(r' \(BuildId: [0-9a-f]+\)$', '', line))
        if m:
            fn = m[2]
            if fn.startswith('operator '):
                fn = fn.split('(')[0]
            else:
                fn = re.sub(r'\(.*$', '', fn)          # drop argument lists
            out.append((fn, m[3]))
    return out


def site(fr, allow_shim):
    for fn, loc in fr:
        if allow_shim and fn.startswith(('exec_shim_', 'shim')):
            return 'HARNESS:' + fn
        if SKIP.search(fn):
            continue
        if LIBRARY.search(loc) or allow_shim:
            loc = re.sub(r'^.*/(src|include|inc|fuzz/src)/', r'\1/', loc)
            loc = re.sub(r':\d+$', '', loc)
            return f'{fn}@{loc}'
    return '?'


rows = []
for log in glob.glob(os.path.join(W, 'out', '*', '*', 'r[0-9]', 'triage', '*.log')):
    parts = log.split('/')
    cfg, fz, rep = parts[-5], parts[-4], parts[-3]
    if cfg.startswith('_'):
        continue
    t = open(log, errors='replace').read()
    m = re.search(r'ERROR: AddressSanitizer: ([\w-]+)|(FUZZ_ASSERT\(\) violation: .*)|runtime error: ([^\n]+)|ERROR: libFuzzer: ([\w-]+)', t)
    kind = next((g for g in (m.groups() if m else ()) if g), 'signal/abort')
    exc = re.search(r"terminate called after throwing an instance of '([^']+)'\s*\n\s*what\(\):\s*([^\n]+)", t)
    if exc:
        kind = f'uncaught {exc[1]}: {exc[2].strip()}'
    elif kind == 'deadly' and 'malloc failure erroneously reported' in t:
        kind = 'abort: malloc failure erroneously reported (libxml2 fuzz-harness consistency check)'
    main_blk = t.split('freed by thread')[0].split('previously allocated')[0]
    crash = site(frames(main_blk), allow_shim=False)
    if crash == '?':
        crash = site(frames(main_blk), allow_shim=True)
    alloc = ''
    if 'allocated by thread' in t:
        alloc = site(frames(t.split('allocated by thread', 1)[1]), allow_shim=True)
    lv = re.findall(r' t:(\d+) (\d+) ', t)   # STITCH graph: (endpoint id, level); deepest = last call
    last_ep = int(max(lv, key=lambda x: int(x[1]))[0]) if lv else None
    free = ''
    if 'freed by thread' in t:
        free = site(frames(t.split('freed by thread', 1)[1].split('previously allocated')[0]), allow_shim=True)
    rows.append({'cfg': cfg, 'fuzzer': fz, 'rep': rep, 'crash': os.path.basename(log)[:-4],
                 'kind': kind[:90], 'site': crash, 'free': free, 'alloc': alloc, 'last_ep': last_ep,
                 'log': log[len(W) + 1:]})

b = collections.OrderedDict()
for r in sorted(rows, key=lambda r: (r['cfg'], r['fuzzer'], r['kind'], r['site'])):
    k = (r['cfg'], 'stitch' if r['fuzzer'] == 'stitch' else 'libFuzzer', r['kind'], r['site'], r['free'])
    e = b.setdefault(k, {'n': 0, 'runs': set(), 'example': r['log'], 'harnesses': set(), 'allocs': collections.Counter(),
                         'last_eps': collections.Counter()})
    e['n'] += 1; e['runs'].add(r['rep']); e['harnesses'].add(r['fuzzer']); e['allocs'][r['alloc']] += 1
    if r['last_ep'] is not None:
        e['last_eps'][r['last_ep']] += 1
out = [{'cfg': k[0], 'fuzzer': k[1], 'kind': k[2], 'site': k[3], 'free': k[4], 'n': v['n'],
        'runs': sorted(v['runs']), 'harnesses': sorted(v['harnesses']), 'example': v['example'],
        'alloc': v['allocs'].most_common(1)[0][0] if v['allocs'] else '',
        'last_eps': [e for e, _ in v['last_eps'].most_common()]} for k, v in b.items()]
json.dump(out, open(os.path.join(W, 'blog', 'data', 'buckets.json'), 'w'), indent=1)
for i, x in enumerate(out):
    print(f"{i:3} {x['cfg']:15} {x['fuzzer']:9} n={x['n']:4} runs={','.join(x['runs']):9} {x['kind'][:38]:38} {x['site'][:60]:60} free={x['free'][:45]}")
