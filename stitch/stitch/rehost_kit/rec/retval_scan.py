#!/usr/bin/env python3
"""Find functions Ghidra typed `void` although the machine code returns a value in x0/w0
(or a recompiled caller reads their result).

usage: retval_scan.py <project_dir>      prints one function name per line

Ghidra decides a return type from the callers it can see. Functions that are only reached through
pointers (C++ vtables, plugin callback tables such as an extractor's CreateExtractor / countTracks
lambdas) have no visible caller, so a returned pointer or count is dropped and the rebuilt
function returns garbage. Machine-code rule used here: on every path to a `ret`, x0/w0 is written
after the last call (bl/blr) in that path's straight-line tail. Plain stores to x0 through memory
do not count. Candidates go to `stitch rehost llm --mode retval`, which reads the disassembly.
"""
import json, os, re, subprocess, sys

proj = sys.argv[1]
cfg = json.load(open(os.path.join(proj, 'rehost.json')))
EXP, LIB, BASE = os.path.join(proj, cfg['export']), os.path.join(proj, cfg['lib']), int(cfg['image_base'], 16)
OBJDUMP = cfg['objdump']
OVR = os.path.join(proj, 'rec/override')
GEN = os.path.join(proj, 'rec/gen')

WRITES_X0 = re.compile(r'^(mov|movz|movk|movn|add|sub|orr|and|eor|ldr|ldur|ldrb|ldrh|ldrsw|ldp|csel|csinc|cset|'
                       r'neg|lsl|lsr|asr|madd|mul|udiv|sdiv|adrp|adr|ubfx|sbfx|sxtw|uxtw)\s+[wx]0\b')

# second signal: a recompiled caller reads the result of the void function (x0 used after the call)
_tus = '\n'.join(open(f'{GEN}/{f}').read() for f in os.listdir(GEN) if f.startswith('f_') and f.endswith('.c'))

FORWARD_ICALL_RE = re.compile(r'\(\*+\(code \*+\)[^;]*\)\([^;]*\);\s*\n\s*return;\s*\n\}\s*$')

def result_consumed(name):
    return re.search(r'=\s*(?:\([^()]*\)\s*)?' + re.escape(name) + r'\s*\(', _tus) is not None

found = set()
for line in list(open(f'{EXP}/functions.tsv'))[1:]:
    name, entry, size, status = line.rstrip('\n').split('\t')
    if os.path.exists(f'{OVR}/{name}.c'):
        src = open(f'{OVR}/{name}.c').read()
    elif os.path.exists(f'{GEN}/f_{name}.c'):
        src = open(f'{GEN}/f_{name}.c').read()
    else:
        continue
    m = re.search(r'^\s*void\s+(?:__thiscall\s+)?' + re.escape(name) + r'\s*\(', src, re.M)
    if not m:
        continue
    if result_consumed(name):
        found.add(name)
        continue
    # a wrapper whose last statement is an indirect call (`(**(code **)(vt + 0x10))(obj); return; }`,
    # e.g. the MediaTrackHelper start lambda forwarding track->start()): it returns the callee's status.
    # The machine-code rule below cannot see it when the tail is spread over out-of-line blocks.
    if 'rehost lift' not in src[:400] and FORWARD_ICALL_RE.search(src):
        found.add(name)
        continue
    a = int(entry, 16) - BASE
    out = subprocess.run([OBJDUMP, '-d', '--no-show-raw-insn', f'--start-address={a:#x}',
                          f'--stop-address={a + int(size):#x}', LIB], capture_output=True, text=True).stdout
    ins = [l.split(':', 1)[1].strip() for l in out.splitlines() if re.match(r'\s+[0-9a-f]+:', l)]
    rets = [i for i, x in enumerate(ins) if x == 'ret' or x.startswith('ret\t')]
    if any(re.match(r'br\s+x(?!30)', x) for x in ins[-3:]):
        # ends in an indirect tail jump (C++ helper forwarding to a host callback, e.g.
        # MediaBufferHelper::data() -> mBuffer->data(handle)): the callee's x0 is the result
        found.add(name)
        continue
    if not rets:
        continue
    ok = True
    for r in rets:
        wrote = False
        used = False
        for x in reversed(ins[:r]):
            if WRITES_X0.match(x):
                wrote = True
                break
            if re.match(r'(bl|blr)\s', x):
                # x0 still holds this callee's result at the ret; it returns it if the tail used it
                wrote = used
                break
            if re.match(r'b\s', x):   # unconditional branch: another block's tail
                break
            # conditional branches only fork the path; testing x0/w0 there is a use of the result
            if re.match(r'(b\.\w+|cbz|cbnz|tbz|tbnz)\s', x):
                if re.search(r'\b[wx]0\b', x):
                    used = True
                continue
            # any read of x0 OR w0 (`cmp w0, #0` testing a returned status counts)
            if re.search(r'\b[wx]0\b', x.split(None, 1)[1] if ' ' in x or '\t' in x else ''):
                used = True
        if not wrote:
            ok = False
            break
    if ok:
        found.add(name)

# forwarding thunks: a void function whose last statement is a direct call to a function that returns a
# value (`f(a, b); return; }` with f non-void, lifted, or itself found above) returns that value too.
# Fixed point, so chains of thunks resolve (start lambda __invoke -> operator() -> track->start()).
TAIL_CALL_RE = re.compile(r'\b([A-Za-z_]\w*)\s*\([^;{}]*\);\s*\n\s*return;\s*\n\}\s*$')
srcs, nonvoid = {}, set()
for line in list(open(f'{EXP}/functions.tsv'))[1:]:
    name = line.split('\t')[0]
    p_ = f'{OVR}/{name}.c' if os.path.exists(f'{OVR}/{name}.c') else f'{GEN}/f_{name}.c'
    if not os.path.exists(p_):
        continue
    src = open(p_).read()
    if re.search(r'^\s*void\s+(?:__thiscall\s+)?' + re.escape(name) + r'\s*\(', src, re.M):
        srcs[name] = src
    else:
        nonvoid.add(name)
changed = True
while changed:
    changed = False
    for name, src in srcs.items():
        if name in found:
            continue
        m = TAIL_CALL_RE.search(src)
        if m and (m.group(1) in nonvoid or m.group(1) in found) and not m.group(1).startswith(('__cfi', '__stack_chk', 'free', 'operator_delete')):
            found.add(name); changed = True
for name in sorted(found):
    print(name)
