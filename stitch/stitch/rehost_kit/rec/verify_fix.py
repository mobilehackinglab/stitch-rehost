#!/usr/bin/env python3
"""Verification-gated LLM repair of rehosted functions (the "improve" loop).

usage: verify_fix.py <project_dir> <budget_usd> <function> [<function> ...]

For each function the swap-in screen (rec/hybrid) has flagged as `differs` or `crash`:
  1. collect evidence from the ORIGINAL binary: which (file, format, scale) rows differ, the first
     differing byte of a dumped output buffer, or the crash backtrace symbolized into the TU
  2. ask the LLM for a corrected definition (Ghidra output + AArch64 disassembly + current TU +
     evidence), regenerate the tree with it as rec/override/<f>.c, rebuild the arm64 hybrid
  3. swap ONLY that function into the original library and re-run the whole corpus
  4. accept iff every row is byte-identical to the original and the function actually ran;
     otherwise feed the new evidence back (up to 4 attempts). Rejected versions are kept in
     rec/rejected/ and the previous override is restored.
Every attempt is logged to rec/verify_fix.jsonl (function, attempt, verdict, rows differing,
calls, cost so far), which is the ground-truth trail the blog reports.
"""
import collections, json, os, re, shutil, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm import LLM

proj, budget = sys.argv[1], float(sys.argv[2])
names = sys.argv[3:]
cfg = json.load(open(os.path.join(proj, 'rehost.json')))
EXP, LIB, BASE = os.path.join(proj, cfg['export']), os.path.join(proj, cfg['lib']), int(cfg['image_base'], 16)
# REHOST_WORKER=N: private generated tree / hybrid build / device dir, so several loops can run at once
WK = os.environ.get('REHOST_WORKER', '')
GEN_REL, HYB = ('rec/gen' + (f'_w{WK}' if WK else '')), ('hybrid' + (f'_w{WK}' if WK else ''))
GEN, OVR, REJ = (os.path.join(proj, d) for d in (GEN_REL, 'rec/override', 'rec/rejected'))
NDK = os.path.dirname(cfg['objdump'])
EMU = os.environ.get('EMU') or cfg.get('device') or 'emulator-5554'
# on-device differential driver: rehost.json "verify" (corpus/driver/ldpath/ref/detail), Quram's by default
VER = cfg.get('verify', {})
SCREEN_ENV = dict(os.environ, EMU=EMU, **{k: VER[j] for k, j in (('QCORPUS', 'corpus'), ('QDRIVER', 'driver'),
                                                                   ('QLDPATH', 'ldpath'), ('QREF', 'ref')) if j in VER})
ADB = [os.path.expanduser('~/Library/Android/sdk/platform-tools/adb'), '-s', EMU]
os.makedirs(REJ, exist_ok=True)
import hashlib
# device dir of the screen (swap_screen.sh: scr_<md5(project path)[:8]>_<out dir with / -> _>)
SCR_TRY = f'/data/local/tmp/q/scr_{hashlib.md5(os.path.abspath(proj).encode()).hexdigest()[:8]}_{HYB}_try'
llm = LLM(os.path.join(proj, 'rec/llm_cache'), budget)
LOG = os.path.join(proj, 'rec/verify_fix.jsonl')

info = {}
for line in list(open(f'{EXP}/functions.tsv'))[1:]:
    n, entry, size, status = line.rstrip('\n').split('\t')
    info[n] = (int(entry, 16), int(size), status)
REF = {}
for l in open(os.path.join(proj, VER.get('ref', 'fidelity/android_all.txt'))):
    REF[' '.join(l.split()[:3]) if ' c=' in l else l.split()[0]] = l.strip()

SYSTEM = """You correct a C translation of one function of an AArch64 Android library. The C is compiled for BOTH x86-64 Linux and AArch64 (LP64, little-endian, GNU C17, clang) and must be behaviourally identical to the original machine code.

It has been tested by swapping it into the ORIGINAL binary (every other function original) and decoding a corpus: the evidence shows where its behaviour differs from the machine code. Find the cause in the disassembly and fix it.

Rules (the rebuilt code is fuzzed for memory-safety bugs of the ORIGINAL, so faithfulness beats tidiness):
- Never add, remove, tighten or loosen a bounds/NULL/length check or a loop bound; never fix a bug. An out-of-bounds access in the machine code must stay one.
- Same memory accesses: address arithmetic, access width, signedness, order of side effects.
- Integer widths, signedness, truncation, wrap-around exactly as the instructions (cast explicitly). AArch64 semantics: LSR/ASR/LSL by register use the amount modulo the width; SDIV/UDIV truncate and x/0 == 0; SMULH/UMULH high halves; CSEL/CSINC/CSNEG; SXTW/UXTW/SXTB extensions; FCVTZS/FCVTZU saturate (NaN -> 0).
- NEON: implement exact lane semantics (saturating SQADD/SQXTN/SQRSHRN, rounding shifts RSHRN/SRSHR, narrowing, widening, lane order, LD1/ST1/LD2/ST2 interleaving) in scalar C.
- Parameter order fixed; fix parameter/return types if the disassembly shows otherwise (x0/w0/d0/v0 at RET).
- A struct returned by value through x8 (indirect result, e.g. std::shared_ptr): Ghidra makes the x8 slot the FIRST parameter and every recompiled caller passes it there. Keep that order; never move it to the end or read x8 instead.
- Stack buffers whose address escapes must be as large as the original frame region they cover.
- Use the globals/macros and unprototyped callee declarations already in the translation unit; pass exactly the arguments the machine code sets up (x0..x7, d0..d7/v0..v7) before each BL.
Output exactly one ```c block with the complete definition of the requested function (static inline helpers named <function>_* may precede it). No #include lines, no other text."""


def sh(cmd, **kw):
    # device output can carry raw bytes (crash reports, subtitle text in legacy encodings)
    return subprocess.run(cmd, capture_output=True, text=True, errors='replace', **kw)


def disasm(name):
    a, size, _ = info[name]
    lo = a - BASE
    out = sh([cfg['objdump'], '-d', '--no-show-raw-insn', f'--start-address={lo:#x}', f'--stop-address={lo + size:#x}', LIB]).stdout
    return '\n'.join(l.strip() for l in out.splitlines() if re.match(r'\s+[0-9a-f]+:', l) or l.endswith('>:'))


def ghidra_raw(name):
    a = info[name][0]
    p = f'{EXP}/funcs/{name}@{a:08x}.c'
    return open(p).read() if os.path.exists(p) else '(decompilation failed)'


def regenerate():
    # same environment and headers as `stitch rehost generate` (gen.py disassembles with OBJDUMP)
    env = dict(os.environ, READELF=f'{NDK}/llvm-readelf', OBJDUMP=cfg.get('objdump', f'{NDK}/llvm-objdump'))
    os.makedirs(GEN, exist_ok=True)
    for f in os.listdir(GEN):
        p = os.path.join(GEN, f)
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    r = sh(['python3', 'rec/gen.py', cfg['export'], cfg.get('closure', 'closure.txt'), cfg['lib'], GEN_REL, 'rec/skip.txt'], cwd=proj, env=env)
    if r.returncode:
        raise RuntimeError('gen.py failed: ' + r.stderr[-2000:])
    for h in ('ghidra_prelude.h', 'manual_decls.h', 'android_decls.h'):
        if os.path.exists(os.path.join(proj, 'rec', h)):
            shutil.copy(os.path.join(proj, 'rec', h), GEN)


def build():
    r = sh(['python3', 'rec/hybrid/build_hybrid.py', GEN_REL, cfg['lib'], HYB], cwd=proj)
    m = re.search(r'failed: (\d+).*link rc=(\d+)', r.stdout)
    return r.stdout if not m or m[2] != '0' else None, [l for l in r.stdout.splitlines() if 'FAIL' in l]


def screen(name):
    """swap `name` alone over the full corpus -> (verdict, calls, differing rows, rc, rows)"""
    open(os.path.join(proj, f'{HYB}/try_list.txt'), 'w').write(name + '\n')
    sh(['zsh', 'rec/hybrid/swap_screen.sh', f'{HYB}/try_list.txt', f'{HYB}/try'], cwd=proj, env=dict(SCREEN_ENV, QHYB=f'{HYB}/libqhybrid.so'))
    rep = json.load(open(os.path.join(proj, f'{HYB}/try/report.json')))[0]
    out = [l.strip() for l in open(os.path.join(proj, f'{HYB}/try/{name}.out'), errors='replace')]
    diffs = [(REF.get(' '.join(l.split()[:3]) if ' c=' in l else l.split()[0]), l) for l in out]
    diffs = [d for d in diffs if d[0] != d[1]]
    return rep, out, diffs


def symbolize(where):
    """orig+0xOFF -> function+delta (Ghidra function table); rehost+0xOFF -> function file:line + source"""
    kind, off = where.split('+0x') if '+0x' in where else (where, '0')
    off = int(off, 16)
    if kind == 'orig':
        best = max(((a - BASE, n) for n, (a, sz, _) in info.items() if 0 <= off - (a - BASE) < max(sz, 1)), default=None)
        return f'original  {best[1]}+{off - best[0]:#x}' if best else f'original  +{off:#x}'
    if kind == 'rehost':
        s = sh([f'{NDK}/llvm-symbolizer', '--obj', os.path.join(proj, f'{HYB}/libqhybrid.so'), f'{off:#x}']).stdout.split('\n')
        fn, loc = s[0].replace('rh_', ''), s[1] if len(s) > 1 else ''
        src = ''
        m = re.match(r'(.*):(\d+):\d+', loc)
        if m and os.path.exists(m[1]):
            lines = open(m[1], errors='replace').read().splitlines()
            src = '   >> ' + lines[int(m[2]) - 1].strip() if 0 < int(m[2]) <= len(lines) else ''
        return f'REHOSTED  {fn} {os.path.basename(loc)}{src}'
    return where


def crash_evidence(out):
    """last completed row + the crash report written by hybrid_rt.c's signal handler"""
    err = open(os.path.join(proj, f'{HYB}/try/{cur_name}.err'), errors='replace').read()
    lines = []
    for l in err.splitlines():
        m = re.match(r'hybrid-crash (signal .*)', l)
        if m:
            lines.append(m[1])
        m = re.match(r'hybrid-crash (pc|lr|frame) (\S+)', l)
        if m:
            lines.append(f'  {m[1]:5} {symbolize(m[2])}')
    if 'rc=124' in err:
        lines.append('TIMEOUT: the decoder did not finish within 300 s (infinite loop?)')
    last = out[-1] if out else '(no row printed: failed on the first decode)'
    return ('The driver FAILED while this function was swapped in (every other function original).\n'
            f'Last completed row: {last}\n' + '\n'.join(lines[:20]) + '\n')


def diff_evidence(diffs, out):
    if ' c=' not in diffs[0][1]:
        return row_diff_evidence(diffs, out)
    by = collections.Counter()
    for ref, got in diffs:
        f = got.split()
        by[(re.sub(r'\d+x\d+_', '', f[0]).replace('.jpg', ''), f[1], f[2])] += 1
    fmt = collections.Counter(d[1].split()[1] for d in diffs)
    scl = collections.Counter(d[1].split()[2] for d in diffs)
    ex = diffs[0]
    f, c, s = ex[1].split()[0], ex[1].split()[1][2:], ex[1].split()[2][2:]
    txt = (f'{len(diffs)} of {len(out)} decoder outputs differ from the original binary.\n'
           f'By colour format: {dict(fmt)}   By scale (1/N): {dict(scl)}\n'
           f'Most affected (image kind, format, scale): {by.most_common(8)}\n'
           f'Example: original `{ex[0]}`\n         swapped  `{ex[1]}`\n')
    return txt + byte_diff(f, c, s)


def row_diff_evidence(diffs, out):
    """keyed rows of a generic driver (`<input> <hash> rc=N`): which inputs differ, then the driver's full
    output for the first one with and without the swap (rehost.json verify.detail: command + input)"""
    txt = (f'{len(diffs)} of {len(out)} inputs give a different result from the original binary.\n'
           f'Differing inputs: {" ".join(d[1].split()[0] for d in diffs[:20])}\n'
           f'Example: original `{diffs[0][0]}`\n         swapped  `{diffs[0][1]}`\n')
    if 'detail' not in VER:
        return txt
    f = diffs[0][1].split()[0]
    res = {}
    for tag, swap in (('orig', ''), ('swap', 'QSWAP=' + cur_name)):
        r = sh(ADB + ['shell', f'cd {VER["corpus"]} && {swap} LD_LIBRARY_PATH={VER.get("ldpath", "")} '
                      f'LD_PRELOAD={SCR_TRY}/libqhybrid.so {VER["detail"]} {f} 2>&1'])
        res[tag] = r.stdout.splitlines()
    import difflib
    d = list(difflib.unified_diff(res['orig'], res['swap'], 'original', 'swapped', n=2, lineterm=''))
    return txt + f'Driver output for {f}, original vs swapped (first 40 diff lines):\n' + '\n'.join(d[:40]) + '\n'


def byte_diff(f, c, s):
    """dump the example output buffer with and without the swap and compare bytes"""
    res = {}
    for tag, swap in (('orig', ''), ('swap', 'QSWAP=' + cur_name)):
        sh(ADB + ['shell', f'cd /data/local/tmp/q/c && {swap} QDIFF_DUMP="{f} {c} {s} /data/local/tmp/q/d_{tag}_{HYB}.bin" '
                  f'LD_LIBRARY_PATH=.. LD_PRELOAD={SCR_TRY}/libqhybrid.so ../qdiff_android2 {f} > /dev/null 2>&1'])
        local = os.path.join(proj, f'{HYB}/d_{tag}.bin')
        sh(ADB + ['pull', f'/data/local/tmp/q/d_{tag}_{HYB}.bin', local])
        res[tag] = open(local, 'rb').read() if os.path.exists(local) else b''
    a, b = res['orig'], res['swap']
    if not a or len(a) != len(b):
        return ''
    idx = [i for i in range(len(a)) if a[i] != b[i]]
    if not idx:
        return ''
    i = idx[0]
    return (f'Output buffer {f} c={c} s={s}: {len(idx)} bytes differ, first at offset {i} (last at {idx[-1]}).\n'
            f'  original bytes [{i}:{i + 16}]: {a[i:i + 16].hex(" ")}\n  swapped  bytes [{i}:{i + 16}]: {b[i:i + 16].hex(" ")}\n'
            f'(0xAA = byte never written; the buffer is pre-filled with 0xAA)\n')


def extract_c(reply):
    m = re.findall(r'```c\s*\n(.*?)```', reply, re.S)
    return max(m, key=len).strip() + '\n' if m else None


def current_tu(name):
    p = f'{GEN}/f_{name}.c'
    return open(p).read() if os.path.exists(p) else ''


def log(rec):
    rec.update(time=time.strftime('%F %T'), spent=round(llm.spent(), 2))
    with open(LOG, 'a') as f:
        f.write(json.dumps(rec) + '\n')
    print(json.dumps(rec), flush=True)


def fix(name):
    global cur_name
    cur_name = name
    ovr = f'{OVR}/{name}.c'
    backup = open(ovr).read() if os.path.exists(ovr) else None
    if os.path.exists(f'{GEN}/f_{name}.c'):
        rep, out, diffs = screen(name)
        log({'function': name, 'attempt': 0, 'verdict': rep['verdict'], 'calls': rep['calls'], 'rows_differing': len(diffs), 'rows': len(out)})
        if rep['verdict'] in ('exact', 'unexercised'):
            return rep['verdict']
        evidence = crash_evidence(out) if rep['verdict'] == 'crash' else diff_evidence(diffs, out)
    else:   # never translated (NEON / failed decompilation): port it, same acceptance gate
        log({'function': name, 'attempt': 0, 'verdict': 'untranslated'})
        evidence = ('No C translation exists yet (Ghidra output is NEON pseudo-code or failed). Translate the '
                    'complete function from the disassembly; the result is swapped into the original binary '
                    'and must produce byte-identical decoder output.')
    history = []
    # attempt 0.5: instruction-level lift (rec/lift_neon.py) -- free, faithful by construction
    if os.environ.get('REHOST_NO_LIFT') is None:
        tmp = os.path.join(proj, f'{HYB}/lift_{name}.c')
        r = sh(['python3', 'rec/lift_neon.py', cfg['export'], cfg['lib'], name], cwd=proj, env=dict(os.environ, LIFT_OUT=tmp))
        if 'lifted' in r.stdout:
            open(ovr, 'w').write(open(tmp).read())
            regenerate()
            err, fails = build()
            if not err and not any(name in l for l in fails):
                rep, out, diffs = screen(name)
                log({'function': name, 'attempt': 'lift', 'verdict': rep['verdict'], 'calls': rep['calls'], 'rows_differing': len(diffs), 'rows': len(out)})
                if rep['verdict'] == 'exact':
                    return 'exact via instruction-level lift'
                if rep['verdict'] == 'unexercised':
                    return 'lifted (corpus never calls it)'
                shutil.copy(ovr, f'{REJ}/{name}.lift.c')
            else:
                log({'function': name, 'attempt': 'lift', 'verdict': 'compile-error'})
            if backup is None:
                os.remove(ovr)
            else:
                open(ovr, 'w').write(backup)
            regenerate(); build()
        else:
            log({'function': name, 'attempt': 'lift', 'verdict': 'not liftable', 'why': r.stdout.strip()[-200:]})
    for attempt in range(1, 5):
        tu = current_tu(name) or '(none yet)\n' + open(f'{GEN}/ghidra_prelude.h').read()[:6000]
        user = (f'Function: {name} (original address {info[name][0] - BASE:#x})\n\n'
                f'=== current translation unit (as compiled; this version is wrong) ===\n{tu}\n\n'
                f'=== Ghidra decompiler output (raw) ===\n{ghidra_raw(name)}\n\n'
                f'=== AArch64 disassembly (ground truth) ===\n{disasm(name)}\n\n'
                f'=== evidence from swapping the current version into the original binary ===\n{evidence}\n')
        if history:
            user += '\n=== your previous attempts (all rejected) ===\n' + '\n'.join(history[-2:])
        reply = llm.chat(f'verify_fix:{name}:{attempt}:{len(evidence)}', SYSTEM, user, effort='high')
        code = extract_c(reply)
        if not code:
            history.append('no ```c block in the reply')
            continue
        open(ovr, 'w').write(f'/* rehost verify-fix: LLM-corrected against swap-in evidence (rec/verify_fix.jsonl) */\n' + code)
        regenerate()
        err, fails = build()
        if err or any(name in l for l in fails):
            history.append(f'attempt {attempt}: did not compile: {fails or err[-1500:]}')
            log({'function': name, 'attempt': attempt, 'verdict': 'compile-error'})
            continue
        rep, out, diffs = screen(name)
        log({'function': name, 'attempt': attempt, 'verdict': rep['verdict'], 'calls': rep['calls'], 'rows_differing': len(diffs), 'rows': len(out)})
        if rep['verdict'] == 'exact':
            return f'exact after {attempt} attempt(s)'
        if rep['verdict'] == 'unexercised':   # compiles, nothing in the corpus reaches it: keep, flagged
            return f'kept UNVERIFIED after {attempt} attempt(s): the corpus never calls it'
        shutil.copy(ovr, f'{REJ}/{name}.verify{attempt}.c')
        evidence = crash_evidence(out) if rep['verdict'] == 'crash' else diff_evidence(diffs, out)
        history.append(f'attempt {attempt} -> {rep["verdict"]}: {evidence[:1500]}')
    if backup is None:
        os.remove(ovr)
    else:
        open(ovr, 'w').write(backup)
    regenerate()
    build()
    return 'not fixed (previous version restored)'


cur_name = None
regenerate()   # this worker's tree reflects the current overrides
build()
for n in names:
    try:
        print(n, '->', fix(n), f'(spent ${llm.spent():.2f})', flush=True)
    except RuntimeError as e:
        print(n, '-> ERROR', e)
        if 'budget' in str(e):
            break
