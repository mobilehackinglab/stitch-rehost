#!/usr/bin/env python3
"""LLM repair / port of decompiled functions until they compile, without changing semantics.

usage: llm_stage.py <project_dir> <mode> <budget_usd> [function ...]
  project_dir  has bin/<lib>.so, <export>/functions.tsv, rec/gen/ (from rebuild.sh), rec/override/
  (port with no functions named: all of rec/skip.txt that has no override)
  mode         repair  - generated TU fails to compile: fix it guided by errors + disassembly
               port    - Ghidra output has NEON / partial-register pseudo-syntax or failed:
                         rewrite as portable scalar C from the disassembly
               retval  - Ghidra typed it void but callers use x0: recover the return value
A function is accepted only when its TU compiles with the target compiler; the result goes
to rec/override/<name>.c, which gen.py prefers over Ghidra's output on the next rebuild.
"""
import json, os, re, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm import LLM

proj, mode, budget = sys.argv[1], sys.argv[2], float(sys.argv[3])
names = sys.argv[4:]
cfg = json.load(open(os.path.join(proj, 'rehost.json')))
EXP, LIB, BASE = os.path.join(proj, cfg['export']), os.path.join(proj, cfg['lib']), int(cfg['image_base'], 16)
GEN, OVR = os.path.join(proj, 'rec/gen'), os.path.join(proj, 'rec/override')
OBJDUMP, CC = cfg['objdump'], cfg['cc_container']
os.makedirs(OVR, exist_ok=True)
llm = LLM(os.path.join(proj, 'rec/llm_cache'), budget)

info = {}
for line in list(open(f'{EXP}/functions.tsv'))[1:]:
    n, entry, size, status = line.rstrip('\n').split('\t')
    info[n] = (int(entry, 16), int(size), status)
PRELUDE = open(os.path.join(GEN, 'ghidra_prelude.h')).read()

SYSTEM = """You turn Ghidra decompiler output into C that compiles as GNU C17 with clang-17 for x86-64 Linux (LP64, little-endian, same as AArch64 LP64) and is behaviourally identical to the original AArch64 machine code you are given.

The rebuilt code will be fuzzed to find memory-safety bugs that exist in the ORIGINAL binary. Therefore:
- Never add, remove, tighten or loosen a bounds check, NULL check, length check or loop bound. Do not "fix" anything that looks like a bug: an out-of-bounds read/write in the machine code must stay one.
- Keep every memory access: same address arithmetic, same access width, same signedness, same order of side effects.
- Keep integer widths, signedness, truncation and wrap-around exactly (cast explicitly). Shifts and divisions must match the AArch64 instruction semantics (LSR/ASR, SDIV/UDIV truncation, division by zero yields 0 on AArch64).
- Keep parameter order. You may correct parameter types, and the return type if the disassembly shows w0/x0 is set before RET and callers consume it.
- Replace NEON pseudo-calls (NEON_*), vector temporaries (auVarN with ._A_B_ field syntax) and register artefacts (unaff_*, extraout_*, in_*) with plain scalar C implementing exactly the lane semantics shown by the instructions (saturation, rounding shifts, narrowing, lane order).
- Keep the bionic stack-canary pattern (tpidr_el0 + 0x28 ... __stack_chk_fail) or drop it; nothing else may change.
- Stack objects: Ghidra often splits one stack struct/array into several scalars (local_XXX, uStack_XXX). When the address of such a local is passed to a callee or indexed, size it from the disassembly's sp offsets and declare a single buffer covering the original frame region, so callees can write exactly as many bytes as in the original frame.
- Globals: use the DAT_/PTR_/named macros already declared in the translation unit; address them as the original does.
- Calls to other recompiled functions use the unprototyped declarations already in the TU; keep the same arguments the machine code passes (count them from the x0..x7 set-up before each BL).
Output exactly one ```c code block containing only the complete definition of the requested function. If you need helpers, write them above it as `static inline` functions whose names start with the requested function's name. No #include lines, no other text."""


def disasm(name):
    a, size, _ = info[name]
    lo = a - BASE
    out = subprocess.run([OBJDUMP, '-d', '--no-show-raw-insn', f'--start-address={lo:#x}',
                          f'--stop-address={lo + size:#x}', LIB], capture_output=True, text=True).stdout
    lines = [l.strip() for l in out.splitlines() if re.match(r'\s+[0-9a-f]+:', l) or l.endswith('>:')]
    return '\n'.join(lines)


def tu_path(name):
    for p in (f'{GEN}/f_{name}.c', f'{GEN}/skipped/f_{name}.c'):
        if os.path.exists(p):
            return p
    return None


def split_tu(text):
    i = text.index('/* decompiled from')
    j = text.index('*/', i) + 3
    return text[:j], text[j:]


def compile_errors(tu_text, name):
    path = f'{GEN}/.llm_try_{name}.c'
    open(path, 'w').write(tu_text)
    # a throwaway container of the STITCH base image with THIS project's tree at /g
    # (the Quram run used a long-lived container, rehost_cc, that had only Quram's tree mounted)
    r = subprocess.run(['docker', 'run', '--rm', '--platform', 'linux/amd64', '-v', f'{os.path.abspath(GEN)}:/g',
                        cfg.get('cc_image', 'stitch_base'), 'clang-17', '-std=gnu17', '-w', '-Wno-int-conversion',
                        '-Wno-incompatible-pointer-types', '-Wno-incompatible-function-pointer-types',
                        '-fsyntax-only', '-ferror-limit=40', '-I/g', f'/g/{os.path.basename(path)}'],
                       capture_output=True, text=True)
    os.remove(path)
    return None if r.returncode == 0 else r.stderr[-12000:]


def extract_c(reply):
    m = re.findall(r'```c\s*\n(.*?)```', reply, re.S)
    return max(m, key=len).strip() + '\n' if m else None


def emptied_calls(orig, code):
    """callees the Ghidra output passes arguments to but the rewrite calls with none (an unprototyped
    declaration lets `f()` compile, and the callee then reads garbage from x0..x7)"""
    with_args = set(re.findall(r'\b([A-Za-z_]\w*)\s*\(\s*[^\s)]', orig))
    return sorted(f for f in set(re.findall(r'\b([A-Za-z_]\w*)\s*\(\s*\)', code[code.find('{'):])) if f in with_args)


def plausibility(name, code, orig=None):
    """Reject rewrites that compile but cannot be the same function (stubs, dropped stores/calls/arguments)."""
    asm = disasm(name).splitlines()
    insns = [l for l in asm if re.match(r'[0-9a-f]+:', l)]
    stores = sum(bool(re.search(r'\b(st[rpu1-4][a-z]*|stp|stur\w*)\b', l)) for l in insns)
    calls = sum(bool(re.search(r'\b(bl|blr)\b', l)) for l in insns)
    body = code[code.find('{'):]
    stmts = body.count(';')
    c_stores = len(re.findall(r'(\*\s*\([^;=]*\)\s*=[^=]|\]\s*=[^=]|->\w+\s*=[^=]|\*\w+\s*=[^=]|memcpy|memset)', body))
    c_calls = len(re.findall(r'\b\w+\s*\(', body)) - len(re.findall(r'\b(if|while|for|switch|return|sizeof)\s*\(', body))
    problems = []
    if re.search(r'\(void\)\s*param_\d+\s*;', body) and stmts < 12:
        problems.append('the body is a stub that ignores its parameters')
    if stmts < len(insns) / 12:
        problems.append(f'only {stmts} statements for {len(insns)} machine instructions')
    if stores >= 3 and c_stores == 0:
        problems.append(f'the machine code has {stores} store instructions but the C stores nothing')
    if calls >= 2 and c_calls < calls / 4:
        problems.append(f'the machine code makes {calls} calls but the C has {c_calls}')
    for f in emptied_calls(orig or '', code):
        problems.append(f'{f}() is called without arguments, but the original passes them (see the x0.. set-up before its BL)')
    return problems


def callers_using(name):
    """call sites where the result of `name` is consumed (for retval mode)."""
    hits = []
    for f in os.listdir(GEN):
        if f.startswith('f_') and f.endswith('.c'):
            for line in open(f'{GEN}/{f}'):
                if re.search(r'=\s*(\([^)]*\)\s*)?' + re.escape(name) + r'\s*\(', line):
                    hits.append(f'{f[2:-2]}: {line.strip()}')
    return hits[:12]


def run(name):
    tp = tu_path(name)
    if tp is None:
        return 'no TU (rebuild first / decompile failed)'
    head, body = split_tu(open(tp).read())
    errs = compile_errors(head + body, name)
    if mode == 'repair' and errs is None:
        return 'already compiles'
    task = {
        'repair': 'The function below does not compile. Fix it.',
        'port': 'The decompiled function below contains NEON / partial-register pseudo-syntax '
                '(or is incomplete). Rewrite it as portable scalar C with identical behaviour.',
        'retval': 'Ghidra typed this function as returning void, but callers consume its result '
                  '(examples below). From the disassembly, determine what w0/x0 holds at every '
                  'RET and rewrite the function to return it with the right type.',
    }[mode]
    extra = ''
    ghidra_body = body
    if mode == 'retval':
        extra = '\n\nCall sites consuming the result:\n' + '\n'.join(callers_using(name))
    for attempt in range(3):
        user = (f'{task}\n\nFunction: {name} (original address {info[name][0] - BASE:#x})\n\n'
                f'=== ghidra_prelude.h ===\n{PRELUDE}\n\n'
                f'=== translation-unit declarations ===\n{head}\n\n'
                f'=== Ghidra decompiler output ===\n{body}\n\n'
                f'=== AArch64 disassembly ===\n{disasm(name)}{extra}\n')
        if errs:
            user += f'\n=== clang-17 errors for the current version ===\n{errs}\n'
        reply = llm.chat(f'{mode}:{name}:{attempt}', SYSTEM, user,
                         effort='medium' if mode != 'repair' else 'low')
        code = extract_c(reply)
        if not code:
            errs = 'your reply contained no ```c block'
            continue
        bad = plausibility(name, code, ghidra_body)
        if bad:
            errs = ('your version compiles but is not a faithful translation: ' + '; '.join(bad) +
                    '. Translate the complete function; do not stub, summarise or omit any part.')
            body = code
            continue
        errs = compile_errors(head + '\n' + code, name)
        if errs is None:
            open(f'{OVR}/{name}.c', 'w').write(f'/* rehost {mode}: LLM-rewritten from Ghidra output + disassembly */\n' + code)
            return f'OK after {attempt + 1} call(s)'
        body = code
    return 'FAILED after 3 calls'


if mode == 'audit':
    for n in sorted(f[:-2] for f in os.listdir(OVR) if f.endswith('.c')):
        if n in info and 'rehost manual' not in open(f'{OVR}/{n}.c').read():
            bad = plausibility(n, open(f'{OVR}/{n}.c').read())
            print(f'{n}: {"OK" if not bad else "REJECT " + "; ".join(bad)}')
    sys.exit(0)

if mode == 'port' and not names:
    # default: every function closure.py left for a manual port that has no override yet
    skip_txt = os.path.join(proj, 'rec/skip.txt')
    if os.path.exists(skip_txt):
        names = [n for n in open(skip_txt).read().split()
                 if n in info and not os.path.exists(f'{OVR}/{n}.c')]
    print(f'port: {len(names)} functions from rec/skip.txt without an override', flush=True)

results = {}
for n in names:
    try:
        results[n] = run(n)
    except Exception as e:  # budget or API failure: stop the stage, keep what we have
        results[n] = f'ERROR {e}'
        if 'budget' in str(e):
            break
    print(f'{n}: {results[n]}  (spent so far ${llm.spent():.2f})', flush=True)
json.dump(results, open(os.path.join(proj, f'rec/llm_{mode}_results.json'), 'w'), indent=1)
