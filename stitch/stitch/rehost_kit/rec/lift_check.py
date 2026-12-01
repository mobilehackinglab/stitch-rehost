#!/usr/bin/env python3
"""Instruction-level oracle for lifted NEON kernels: run the ORIGINAL machine code in Unicorn
(AArch64 CPU emulator) and the lifted C natively, on the same random inputs, and compare.

usage: lift_check.py <export_dir> <lib.so> <function> [trials]

Kernel calling convention assumed (the IDCT kernels): x0 = 64 x int16 table, x1 = 64 x int16
coefficient block, x2 = array of 8 output row pointers, w3 = output column.
On a mismatch the lifted C is rebuilt with LIFT_TRACE and the register file is compared after
every instruction: the first diverging instruction is printed.
"""
import os, random, struct, subprocess, sys, tempfile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import *

exp, lib, name = sys.argv[1:4]
trials = int(sys.argv[4]) if len(sys.argv) > 4 else 300
HERE = os.path.dirname(os.path.abspath(__file__))
info = {}
for line in list(open(f'{exp}/functions.tsv'))[1:]:
    n, e, sz, _ = line.rstrip('\n').split('\t')
    info[n] = (int(e, 16) - 0x100000, int(sz))
entry, size = info[name]
image = open(lib, 'rb').read()
IMG = 0x0                      # file mapped at vaddr 0 (text/rodata are file-backed at their vaddr)
DATA, STACK, RET = 0x10000000, 0x20000000, 0x30000000
VREGS = [globals()[f'UC_ARM64_REG_V{i}'] for i in range(32)] + [globals()[f'UC_ARM64_REG_X{i}'] for i in range(29)] + [UC_ARM64_REG_X29, UC_ARM64_REG_X30]


def run_original(tab, coef, col, trace=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(IMG, (len(image) + 0xfff) & ~0xfff)
    mu.mem_write(IMG, image)
    mu.mem_map(DATA, 0x10000); mu.mem_map(STACK, 0x10000); mu.mem_map(RET, 0x1000)
    mu.mem_write(DATA, struct.pack('<64h', *tab)); mu.mem_write(DATA + 0x100, struct.pack('<64h', *coef))
    rows = [DATA + 0x1000 + r * 64 for r in range(8)]
    mu.mem_write(DATA + 0x800, struct.pack('<8Q', *rows))
    mu.mem_write(DATA + 0x1000, b'\xaa' * 0x400)
    # FPCR/CPACR: unicorn enables FP/SIMD by default for AArch64
    mu.reg_write(UC_ARM64_REG_X0, DATA); mu.reg_write(UC_ARM64_REG_X1, DATA + 0x100)
    mu.reg_write(UC_ARM64_REG_X2, DATA + 0x800); mu.reg_write(UC_ARM64_REG_X3, col)
    mu.reg_write(UC_ARM64_REG_SP, STACK + 0x8000); mu.reg_write(UC_ARM64_REG_X30, RET)
    if trace is not None:
        def hook(uc, addr, sz, _):
            trace.append((addr, [uc.reg_read(r) for r in VREGS]))
        mu.hook_add(UC_HOOK_CODE, hook, begin=entry, end=entry + size)
    mu.emu_start(entry, RET, count=200000)
    return bytes(mu.mem_read(DATA + 0x1000, 0x400))


def build(trace, d=None):
    d = d or tempfile.mkdtemp()
    src = f'{d}/k.c'
    env = dict(os.environ, LIFT_OUT=src)
    if trace:
        env['LIFT_TRACE'] = '1'
    subprocess.run([sys.executable, f'{HERE}/lift_neon.py', exp, lib, name], env=env, check=True, capture_output=True)
    body = open(src).read()
    harness = HARNESS_HEAD + body + HARNESS_MAIN.replace('KERNEL', name)
    open(f'{d}/h.c', 'w').write(harness)
    return d


HARNESS_HEAD = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
unsigned char *quram_img;
#define QADDR(a) ((void *)(quram_img + ((unsigned long)(a) - 0x100000UL)))
static FILE *tf;
static void lift_trace(unsigned long a, void *v, void *x) { if (tf) { fwrite(&a, 8, 1, tf); fwrite(v, 16, 32, tf); fwrite(x, 8, 31, tf); } }
"""
HARNESS_MAIN = r"""
int main(int c, char **v) {   /* lib dir n [trace]: in_<i>.bin -> out_<i>.bin */
  FILE *f = fopen(v[1], "rb"); fseek(f, 0, 2); long n = ftell(f); rewind(f);
  quram_img = malloc(n); fread(quram_img, 1, n, f); fclose(f);
  int cnt = atoi(v[3]);
  for (int t = 0; t < cnt; t++) {
    char p[512]; int16_t tab[64], coef[64]; unsigned col;
    snprintf(p, sizeof p, "%s/in_%d.bin", v[2], t); f = fopen(p, "rb"); fread(tab, 2, 64, f); fread(coef, 2, 64, f); fread(&col, 4, 1, f); fclose(f);
    if (c > 4) { snprintf(p, sizeof p, "%s/trace_%d.bin", v[2], t); tf = fopen(p, "wb"); }
    unsigned char out[0x400]; memset(out, 0xaa, sizeof out);
    unsigned char *rows[8]; for (int r = 0; r < 8; r++) rows[r] = out + r * 64;
    KERNEL((long)tab, (long)coef, (long)rows, col, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    snprintf(p, sizeof p, "%s/out_%d.bin", v[2], t); f = fopen(p, "wb"); fwrite(out, 1, sizeof out, f); fclose(f);
    if (tf) { fclose(tf); tf = 0; }
  }
  return 0;
}
"""


def run_lifted(d, cases, trace=False):
    for i, (tab, coef, col) in enumerate(cases):
        open(f'{d}/in_{i}.bin', 'wb').write(struct.pack('<64h', *tab) + struct.pack('<64h', *coef) + struct.pack('<I', col))
    # runs inside the rehost_tools container (Unicorn + clang-17): see rec/lift_check.sh
    subprocess.run(['clang-17', '-O1', '-w', '-o', f'{d}/h', f'{d}/h.c'], check=True)
    subprocess.run([f'{d}/h', lib, d, str(len(cases))] + (['trace'] if trace else []), check=True)
    return [open(f'{d}/out_{i}.bin', 'rb').read() for i in range(len(cases))]


rng = random.Random(1)
cases = []
for t in range(trials):
    tab = [rng.choice([1, 2, 3, 16, 99, 255]) for _ in range(64)]
    dens = rng.choice([0, 1, 3, 10, 64])
    coef = [0] * 64
    for i in rng.sample(range(64), dens):
        coef[i] = rng.choice([rng.randint(-2048, 2047), rng.randint(-32768, 32767), rng.randint(-8, 8)])
    if rng.random() < 0.5:
        coef[0] = rng.randint(-1024, 1023)
    cases.append((tab, coef, rng.randint(0, 8)))
d = build(False)
lifted = run_lifted(d, cases)
bad = [i for i, c in enumerate(cases) if run_original(*c) != lifted[i]]
if not bad:
    print(f'{name}: {trials} random trials identical to the original machine code (Unicorn)')
    sys.exit(0)
print(f'{name}: MISMATCH in {len(bad)}/{trials} trials, first {bad[0]}')
o0, l0 = run_original(*cases[bad[0]]), lifted[bad[0]]
diffb = [i for i in range(len(o0)) if o0[i] != l0[i]]
print('output bytes differing:', len(diffb), 'rows/cols', sorted({(i // 64, i % 64) for i in diffb})[:12])
print('orig  row0', o0[:16].hex(' '), '\nlifted row0', l0[:16].hex(' '))
c = cases[bad[0]]
tr = []
run_original(*c, trace=tr)
dt = build(True)
run_lifted(dt, [c], trace=True)
raw = open(f'{dt}/trace_0.bin', 'rb').read()
ctr = []
REC = 8 + 512 + 248
for i in range(0, len(raw), REC):
    a = struct.unpack_from('<Q', raw, i)[0]
    ctr.append((a, [int.from_bytes(raw[i + 8 + 16 * k:i + 24 + 16 * k], 'little') for k in range(32)] +
                   list(struct.unpack_from('<31Q', raw, i + 520))))
upath = [a for a, _ in tr]; cpath = [a for a, _ in ctr]
cset = set(cpath)
uexec = [a for a in upath if a in cset or True]
print('executed (orig) %d insns, (lifted, traced subset) %d' % (len(upath), len(cpath)))
uonly = [a for a in dict.fromkeys(upath) if a not in cset]
print('first addresses executed by the original but never by the lifted code:', [hex(a) for a in uonly[:8]])
print('orig path  :', ' '.join(f'{a:x}' for a in upath[-40:]))
print('lifted path:', ' '.join(f'{a:x}' for a in cpath[-30:]))
ustate = {}   # unicorn hook fires BEFORE an instruction: state after insn k == state at hook k+1
for k in range(len(tr) - 1):
    ustate.setdefault(tr[k][0], []).append(tr[k + 1][1])
seen = {}
for a, regs in ctr:
    j = seen.get(a, 0); seen[a] = j + 1
    if a not in ustate or j >= len(ustate[a]):
        continue
    u = ustate[a][j]
    diff = [k for k in range(63) if u[k] != regs[k] and k != 62 and not (k >= 32 and (0x10000000 <= u[k] < 0x40000000 or (u[k] < 0x400000 and regs[k] >= 1 << 40)))]
    if diff:
        nm = lambda k: f'v{k}' if k < 32 else f'x{k - 32}'
        print(f'first divergence after instruction {a:#x}: ' + ', '.join(f'{nm(k)} orig={u[k]:x} lifted={regs[k]:x}' for k in diff[:4]))
        break
sys.exit(1)
