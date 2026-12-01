#!/usr/bin/env python3
"""Per-instruction oracle for rec/lift_neon.py: each instruction form is executed on the arm64 device
(one assembled stub per form, random register state) and compared with the C the lifter emits for it.

usage: lift_selftest.py [--trials 40] [--filter <regex>] [--forms <file>] [--device <adb serial>]
  --forms   extra instruction lines to test (one "op args" per line; registers v0-v7 / x0-x7 only,
            no memory operands or branches)
The built-in list covers the data-processing forms (scalar, NEON integer, NEON/scalar FP). FP tests
use finite, moderately sized inputs: NaN payloads and denormal flushing are not compared.
The C side is compiled and run in the stitch_base image (x86-64), like every rehost build.
"""
import argparse, os, random, re, struct, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument('--trials', type=int, default=40); ap.add_argument('--filter'); ap.add_argument('--forms')
ap.add_argument('--device', default=os.environ.get('ANDROID_SERIAL'), help='adb serial of the arm64 device used as the oracle')
a_ = ap.parse_args()
HERE = os.path.dirname(os.path.abspath(__file__))
NDK = os.path.expanduser('~/Library/Android/sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin')

FORMS = """
adc w0, w1, w2
bics w0, w1, w2
eon w0, w1, w2
and w0, w1, w2, asr #31
and x0, x1, x2, asr #31
orr w0, w1, w2, lsr #7
eor w0, w1, w2, ror #9
bic w0, w1, w2, asr #3
add w0, w1, w2, asr #5
sub w0, w1, w2, asr #31
add x0, x1, x2, asr #5
add w0, w1, w2, lsr #5
sub x0, x1, w2, sxtw #2
add x0, x1, w2, uxtb
adds w0, w1, w2, asr #3
asr w0, w1, #5
asr w0, w1, w2
lsr w0, w1, w2
lsl w0, w1, w2
ror w0, w1, #5
madd w0, w1, w2, w3
msub x0, x1, x2, x3
smull x0, w1, w2
umulh x0, x1, x2
smulh x0, x1, x2
sdiv w0, w1, w2
udiv x0, x1, x2
ubfx w0, w1, #3, #7
sbfx x0, x1, #3, #7
sbfiz w0, w1, #3, #7
ubfiz x0, x1, #3, #7
bfi w0, w1, #3, #7
bfxil w0, w1, #3, #7
clz w0, w1
rbit w0, w1
rev w0, w1
rev16 w0, w1
rev32 x0, x1
csel w0, w1, w2, lt
csinc w0, w1, w2, hi
csneg x0, x1, x2, ge
csinv w0, w1, w2, eq
cinc w0, w1, ne
cset w0, mi
csetm x0, vs
cneg w0, w1, le
sxtw x0, w1
sxth w0, w1
uxtb w0, w1
negs w0, w1
neg x0, x1, lsl #3
neg w0, w1, asr #2
neg w0, w1
mvn w0, w1, lsl #4
mvn x0, x1, asr #9
cmp w1, #0x3, lsl #12
add x0, x1, #0x3, lsl #12
sub w0, w1, #0x7, lsl #12
cmn w1, #0x5
ngc w0, w1
sbc w0, w1, w2
adcs w0, w1, w2
tst x1, #0xff00
and w0, w1, #0xf0f0f0f0
movn w0, #0x12
mov w0, #-0x1235
movz x0, #0x12, lsl #32
mvn w0, w1
orn x0, x1, x2
movk x0, #0x1234, lsl #16
eon x0, x1, x2, lsl #3
orn w0, w1, w2
cinv w0, w1, hi
cinv x0, x1, le
mneg w0, w1, w2
mneg x0, x1, x2
extr w0, w1, w2, #7
extr x0, x1, x2, #13
smov w0, v1.h[3]
smov x0, v1.s[1]
mov d0, v1.d[1]
mov s0, v1.s[2]
mov h0, v1.h[5]
mov b0, v1.b[6]
addp d0, v1.2d
addhn v0.8b, v1.8h, v2.8h
addhn2 v0.16b, v1.8h, v2.8h
addhn v0.2s, v1.2d, v2.2d
raddhn v0.4h, v1.4s, v2.4s
raddhn2 v0.8h, v1.4s, v2.4s
subhn v0.8b, v1.8h, v2.8h
cls v0.4s, v1.4s
cmtst v0.16b, v1.16b, v2.16b
cmp w1, w2, asr #3
cmp x1, x2
cmn w1, w2
tst w1, w2, lsr #3
ccmp w1, w2, #0x4, ne
ccmn x1, #0x5, #0x2, ge
subs w0, w1, w2
adds x0, x1, x2
ands w0, w1, w2
cmtst v0.4h, v1.4h, v2.4h
mla v0.4s, v1.4s, v2.s[1]
mls v0.4s, v1.4s, v2.s[3]
mul v0.4s, v1.4s, v2.s[0]
mul v0.8h, v1.8h, v2.h[0]
movi v0.4s, #0x12, msl #8
movi v0.2s, #0x34, msl #16
mvni v0.4h, #0x56
mvni v0.4h, #0x56, lsl #8
mvni v0.4s, #0x12
mvni v0.4s, #0x12, lsl #16
mvni v0.4s, #0x12, msl #8
mvni v0.8h, #0x9
orn v0.16b, v1.16b, v2.16b
sabd v0.2s, v1.2s, v2.2s
uabd v0.8b, v1.8b, v2.8b
saddl v0.2d, v1.2s, v2.2s
saddl v0.4s, v1.4h, v2.4h
saddl v0.8h, v1.8b, v2.8b
saddl2 v0.2d, v1.4s, v2.4s
saddl2 v0.4s, v1.8h, v2.8h
uaddl v0.2d, v1.2s, v2.2s
uaddl v0.8h, v1.8b, v2.8b
uaddl2 v0.2d, v1.4s, v2.4s
uaddl2 v0.8h, v1.16b, v2.16b
ssubl v0.2d, v1.2s, v2.2s
ssubl v0.4s, v1.4h, v2.4h
ssubl2 v0.4s, v1.8h, v2.8h
usubl v0.8h, v1.8b, v2.8b
ssubw v0.4s, v1.4s, v2.4h
ssubw2 v0.2d, v1.2d, v2.4s
ssubw2 v0.4s, v1.4s, v2.8h
saddlv s0, v1.4h
saddlv s0, v1.8h
uaddlv s0, v1.4h
uaddlv s0, v1.8h
uaddlv h0, v1.16b
uaddlp v0.2d, v1.4s
saddlp v0.4s, v1.8h
shadd v0.4h, v1.4h, v2.4h
shadd v0.4s, v1.4s, v2.4s
shadd v0.8h, v1.8h, v2.8h
shsub v0.4s, v1.4s, v2.4s
uhsub v0.16b, v1.16b, v2.16b
urhadd v0.16b, v1.16b, v2.16b
smax v0.2s, v1.2s, v2.2s
smax v0.4s, v1.4s, v2.4s
smax v0.8h, v1.8h, v2.8h
smax v0.8b, v1.8b, v2.8b
smin v0.4s, v1.4s, v2.4s
smin v0.4h, v1.4h, v2.4h
umax v0.4s, v1.4s, v2.4s
umin v0.4h, v1.4h, v2.4h
umin v0.2s, v1.2s, v2.2s
smaxv h0, v1.8h
smaxv s0, v1.4s
sminv h0, v1.4h
sminv s0, v1.4s
sqadd v0.2d, v1.2d, v2.2d
sqadd v0.4h, v1.4h, v2.4h
sqadd v0.4s, v1.4s, v2.4s
sqadd v0.8h, v1.8h, v2.8h
sqsub v0.4s, v1.4s, v2.4s
sqsub v0.2d, v1.2d, v2.2d
uqadd v0.16b, v1.16b, v2.16b
uqsub v0.2s, v1.2s, v2.2s
sqdmulh v0.4s, v1.4s, v2.4s
sqdmulh v0.8h, v1.8h, v2.8h
sqdmulh v0.4s, v1.4s, v2.s[2]
sqrdmulh v0.4s, v1.4s, v2.4s
sqrdmulh v0.4h, v1.4h, v2.4h
sqdmull v0.2d, v1.2s, v2.2s
sqdmull2 v0.2d, v1.4s, v2.4s
sqshl v0.4s, v1.4s, #5
sqshl v0.8h, v1.8h, #3
sqshl v0.4s, v1.4s, v2.4s
uqshl v0.4s, v1.4s, #7
sqshlu v0.4s, v1.4s, #7
sqshrun v0.4h, v1.4s, #9
sqshrun2 v0.8h, v1.4s, #3
sqrshrun v0.8b, v1.8h, #4
uqxtn v0.4h, v1.4s
uqshrn v0.4h, v1.4s, #6
ssra v0.16b, v1.16b, #3
ssra v0.2s, v1.2s, #11
ssra v0.4h, v1.4h, #5
ssra v0.4s, v1.4s, #17
ssra v0.8h, v1.8h, #9
usra v0.16b, v1.16b, #3
usra v0.2s, v1.2s, #11
usra v0.4s, v1.4s, #31
usra v0.8h, v1.8h, #15
srsra v0.4s, v1.4s, #6
ursra v0.4s, v1.4s, #6
zip1 v0.2d, v1.2d, v2.2d
zip1 v0.2s, v1.2s, v2.2s
zip1 v0.4h, v1.4h, v2.4h
zip1 v0.4s, v1.4s, v2.4s
zip1 v0.8b, v1.8b, v2.8b
zip1 v0.8h, v1.8h, v2.8h
zip2 v0.2d, v1.2d, v2.2d
zip2 v0.4h, v1.4h, v2.4h
zip2 v0.4s, v1.4s, v2.4s
zip2 v0.8b, v1.8b, v2.8b
zip2 v0.16b, v1.16b, v2.16b
add v0.4s, v1.4s, v2.4s
sub v0.8h, v1.8h, v2.8h
mul v0.4s, v1.4s, v2.4s
mla v0.4s, v1.4s, v2.4s
uzp1 v0.4s, v1.4s, v2.4s
trn2 v0.8h, v1.8h, v2.8h
sshr v0.4s, v1.4s, #7
srshr v0.4s, v1.4s, #7
sqrshrn v0.4h, v1.4s, #9
sqxtn v0.4h, v1.4s
sqxtun v0.8b, v1.8h
smull v0.2d, v1.2s, v2.2s
smlal2 v0.2d, v1.4s, v2.4s
uaddw v0.4s, v1.4s, v2.4h
ushl v0.4s, v1.4s, v2.4s
sshl v0.4s, v1.4s, v2.4s
rev64 v0.4s, v1.4s
ext v0.16b, v1.16b, v2.16b, #5
addv s0, v1.4s
umaxv h0, v1.8h
cmhi v0.4s, v1.4s, v2.4s
bsl v0.16b, v1.16b, v2.16b
abs v0.4s, v1.4s
F fadd v0.2d, v1.2d, v2.2d
F fadd v0.4s, v1.4s, v2.4s
F fadd v0.2s, v1.2s, v2.2s
F fsub v0.2d, v1.2d, v2.2d
F fsub v0.4s, v1.4s, v2.4s
F fmul v0.2d, v1.2d, v2.2d
F fmul v0.4s, v1.4s, v2.4s
F fmul v0.2d, v1.2d, v2.d[0]
F fmul v0.4s, v1.4s, v2.s[0]
F fmul v0.2s, v1.2s, v2.s[0]
F fdiv v0.2d, v1.2d, v2.2d
F fdiv v0.4s, v1.4s, v2.4s
F fneg v0.4s, v1.4s
F fabs v0.2d, v1.2d
F fmaxnm v0.2d, v1.2d, v2.2d
F fmaxnm v0.4s, v1.4s, v2.4s
F fminnm v0.4s, v1.4s, v2.4s
F fmla v0.4s, v1.4s, v2.4s
F fmls v0.2d, v1.2d, v2.2d
F fcmgt v0.2d, v1.2d, v2.2d
F fcmgt v0.4s, v1.4s, v2.4s
F fcmlt v0.2d, v1.2d, #0.0
F fcmge v0.4s, v1.4s, v2.4s
F fcvtl v0.2d, v1.2s
F fcvtl2 v0.2d, v1.4s
F fcvtn v0.2s, v1.2d
F fcvtzs v0.2d, v1.2d
F fcvtzs v0.4s, v1.4s
F fcvtzu v0.4s, v1.4s
F fcvtzs d0, d1
F fcvtzs s0, s1
F fcvtzs w0, s1
F fcvtas w0, s1
F fcvtms w0, d1
I scvtf v0.2d, v1.2d
I scvtf v0.4s, v1.4s
I scvtf v0.2s, v1.2s
I ucvtf v0.2d, v1.2d
I ucvtf v0.4s, v1.4s
F fmaxnm s0, s1, s2
F fminnm s0, s1, s2
F fminnm d0, d1, d2
F fmadd s0, s1, s2, s3
F fmadd d0, d1, d2, d3
F fmsub d0, d1, d2, d3
F fmul d0, d1, d2
F fadd s0, s1, s2
F fsqrt d0, d1
F fcvt d0, s1
F fcvt s0, d1
H fcvt s0, h1
fmov v0.2d, #1.00000000
fmov v0.2d, #-0.50000000
fmov v0.4s, #2.00000000
fmov v0.2s, #1.00000000
"""

forms = [l.strip() for l in FORMS.strip().splitlines() if l.strip()]
if a_.forms:
    forms += [l.strip() for l in open(a_.forms) if l.strip() and not l.startswith('#')]
if a_.filter:
    forms = [f for f in forms if re.search(a_.filter, f)]
tests = []
for f in forms:
    kind = ''
    if f[:2] in ('F ', 'I ', 'H '):
        kind, f = f[0], f[2:]
    op, _, args = f.partition(' ')
    tests.append((kind, op, args.strip()))

# --- the lifter's lift_one, loaded without running its command line ---
tmp = tempfile.mkdtemp(prefix='liftself_')
open(f'{tmp}/functions.tsv', 'w').write('name\tentry\tsize\tx\n')
src = open(f'{HERE}/lift_neon.py').read().split('\nSTARTS = sorted(')[0]
ns = {'__name__': 'lift', '__file__': f'{HERE}/lift_neon.py'}
argv, sys.argv = sys.argv, ['lift_neon.py', tmp, '/dev/null']
exec(compile(src, 'lift_neon.py', 'exec'), ns)
sys.argv = argv
lift_one = ns['lift_one']

rnd = random.Random(1234)
EDGE = [0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff, 0x7fffffffffffffff,
        0x8000000000000000, 0xffffffffffffffff]


def rand_vec(kind):
    if kind == 'F':   # finite floats / doubles of mixed magnitude, as raw lanes chosen per trial
        mode = rnd.random()
        if mode < 0.5:
            return struct.pack('<4f', *[rnd.choice([1, -1]) * rnd.uniform(0, 10 ** rnd.randint(-3, 9)) for _ in range(4)])
        return struct.pack('<2d', *[rnd.choice([1, -1]) * rnd.uniform(0, 10 ** rnd.randint(-3, 12)) for _ in range(2)])
    if kind == 'H':
        return struct.pack('<8H', *[rnd.getrandbits(16) for _ in range(8)])
    b = bytearray(rnd.getrandbits(128).to_bytes(16, 'little'))
    if rnd.random() < 0.35:   # saturation / sign edges in some lanes
        for e in (1, 2, 4, 8):
            if rnd.random() < 0.4:
                i = rnd.randrange(16 // e)
                b[i * e:(i + 1) * e] = (rnd.choice(EDGE) & ((1 << (8 * e)) - 1)).to_bytes(e, 'little')
    return bytes(b)


def fvec(args, kind):
    """FP tests: operands of one instruction must share a lane type"""
    dbl = bool(re.search(r'\.2d|\.d\[|\bd\d', args)) and not re.search(r'\.[24]s|\.s\[|\bs\d', args)
    if kind == 'F':
        if 'fcvtn' in args or re.search(r'd\d+, s\d+|s\d+, d\d+', args):
            pass
        vals = [rnd.choice([1, -1]) * rnd.uniform(0, 10 ** rnd.randint(-3, 9)) for _ in range(4)]
        if rnd.random() < 0.2:
            vals[rnd.randrange(4)] = rnd.choice([0.0, -0.0, 0.5, -0.5, 1.5, 2.5, -2.5, 3e9, -3e9, 1e19, -1e19, 4294967296.0])
        return struct.pack('<2d', *vals[:2]) if dbl else struct.pack('<4f', *vals)
    return rand_vec(kind)


cases = []   # (test index, v[0..7] bytes, x[0..7], nzcv)
for ti, (kind, op, args) in enumerate(tests):
    for _ in range(a_.trials):
        srcdbl = None
        vs = []
        for r in range(8):
            if kind == 'F':
                # source lane type: fcvtl takes floats, fcvtn doubles, fcvt by its source register
                m = re.search(r', (?:v\d+\.(\d?[sd])|([sd])\d+)', args)
                t = (m[1] or m[2]) if m else '2d'
                vs.append(struct.pack('<2d', *[rnd.choice([1, -1]) * rnd.uniform(0, 10 ** rnd.randint(-3, 10)) for _ in range(2)]) if 'd' in t
                          else struct.pack('<4f', *[rnd.choice([1, -1]) * rnd.uniform(0, 10 ** rnd.randint(-3, 10)) for _ in range(4)]))
                if rnd.random() < 0.15:
                    sp = rnd.choice([0.0, -0.0, 0.5, -0.5, 1.5, 2.5, -2.5, 3e9, -3e9, 1e19, -1e19, 4294967296.0, 2147483648.0])
                    vs[-1] = struct.pack('<2d', sp, sp) if 'd' in t else struct.pack('<4f', sp, sp, sp, sp)
            else:
                vs.append(rand_vec(kind))
        xs = [rnd.choice(EDGE) if rnd.random() < 0.2 else rnd.getrandbits(64) for _ in range(8)]
        cases.append((ti, vs, xs, rnd.getrandbits(4)))

# --- the oracle: the real instruction on the arm64 device, one stub per form ---
# stub(state): state = v0..v7 (8 x 16 bytes), x0..x7, nzcv; loads the registers, runs the one instruction, stores them back
asm = ['.text']
for ti, (_, op, args) in enumerate(tests):
    asm += [f'stub_{ti}:', ' mov x9, x0', ' ldp q0, q1, [x9]', ' ldp q2, q3, [x9, #32]', ' ldp q4, q5, [x9, #64]', ' ldp q6, q7, [x9, #96]',
            ' ldr x10, [x9, #192]', ' msr nzcv, x10', ' ldp x0, x1, [x9, #128]', ' ldp x2, x3, [x9, #144]', ' ldp x4, x5, [x9, #160]', ' ldp x6, x7, [x9, #176]',
            f' {op} {args}',
            ' stp x0, x1, [x9, #128]', ' stp x2, x3, [x9, #144]', ' stp x4, x5, [x9, #160]', ' stp x6, x7, [x9, #176]',
            ' stp q0, q1, [x9]', ' stp q2, q3, [x9, #32]', ' stp q4, q5, [x9, #64]', ' stp q6, q7, [x9, #96]', ' mrs x10, nzcv', ' str x10, [x9, #192]', ' ret']
asm += ['.data', '.globl stub_table', 'stub_table:'] + [f' .quad stub_{i}' for i in range(len(tests))]
open(f'{tmp}/stubs.S', 'w').write('\n'.join(asm) + '\n')
open(f'{tmp}/drv.c', 'w').write(r"""#include <stdint.h>
#include <stdio.h>
#include <string.h>
struct st { uint64_t v[8][2]; uint64_t x[8]; uint64_t nzcv; };
extern void (*stub_table[])(struct st *);
int main(void) {
  int ti; unsigned nz;
  while (scanf("%d %x", &ti, &nz) == 2) {
    struct st s; memset(&s, 0, sizeof s); s.nzcv = (uint64_t)nz << 28;
    for (int i = 0; i < 8; i++) { unsigned long long a, b; scanf("%llx %llx", &a, &b); s.v[i][0] = a; s.v[i][1] = b; }
    for (int i = 0; i < 8; i++) { unsigned long long a; scanf("%llx", &a); s.x[i] = a; }
    stub_table[ti](&s);
    for (int i = 0; i < 8; i++) printf("%016llx %016llx ", (unsigned long long)s.v[i][0], (unsigned long long)s.v[i][1]);
    for (int i = 0; i < 8; i++) printf("%016llx ", (unsigned long long)s.x[i]);
    printf("%x\n", (unsigned)((s.nzcv >> 28) & 15));
  }
  return 0; }
""")
with open(f'{tmp}/in.txt', 'w') as f:
    for ti, vs, xs, nzcv in cases:
        f.write(f'{ti} {nzcv:x} ' + ' '.join(f'{int.from_bytes(v[:8], "little"):x} {int.from_bytes(v[8:], "little"):x}' for v in vs)
                + ' ' + ' '.join(f'{x:x}' for x in xs) + '\n')
subprocess.run([f'{NDK}/aarch64-linux-android31-clang', '-O1', f'{tmp}/drv.c', f'{tmp}/stubs.S', '-o', f'{tmp}/liftself_arm64'], check=True)
adb = ['adb'] + (['-s', a_.device] if a_.device else [])
RD = '/data/local/tmp/liftself'
subprocess.run(adb + ['shell', f'mkdir -p {RD}'], check=True)
subprocess.run(adb + ['push', f'{tmp}/liftself_arm64', f'{tmp}/in.txt', RD + '/'], check=True, capture_output=True)
out = subprocess.run(adb + ['shell', f'cd {RD} && ./liftself_arm64 < in.txt; rm -rf {RD}'], capture_output=True, text=True).stdout
olines = [l for l in out.replace('\r', '').splitlines() if l.strip()]
if len(olines) != len(cases):
    sys.exit(f'device oracle failed ({len(olines)} of {len(cases)} results):\n' + out[-1500:])
want = []
for l in olines:
    t = l.split()
    want.append(([int(t[2 * i], 16).to_bytes(8, 'little') + int(t[2 * i + 1], 16).to_bytes(8, 'little') for i in range(8)],
                 [int(t[16 + i], 16) for i in range(8)], int(t[24], 16)))

# --- lifted C ---
c = ['#include <stdint.h>', '#include <stdio.h>', '#include <string.h>', '#include <math.h>',
     'typedef union { uint8_t b[16]; int8_t sb[16]; uint16_t h[8]; int16_t sh[8]; uint32_t s[4]; int32_t ss[4]; uint64_t d[2]; int64_t sd[2]; } qv;',
     '#define QADDR(a) ((void *)0)']
unsup = {}
for ti, (kind, op, args) in enumerate(tests):
    try:
        body = lift_one(op, args, 0, 0, 4, set())
    except Exception as e:
        unsup[ti] = f'{type(e).__name__}: {e}'; body = ''
    c.append(f'static void t{ti}(qv *v, uint64_t *x, int *f) {{ int fn = f[0], fz = f[1], fc = f[2], fv = f[3]; uint64_t sp = 0; (void)sp;\n  {body}\n  f[0] = fn; f[1] = fz; f[2] = fc; f[3] = fv; }}')
c.append('static void (*T[])(qv *, uint64_t *, int *) = {' + ', '.join(f't{i}' for i in range(len(tests))) + '};')
c.append(r'''int main(void) {
  int ti; unsigned nz;
  while (scanf("%d %x", &ti, &nz) == 2) {
    qv v[32]; uint64_t x[31]; int f[4] = {(nz >> 3) & 1, (nz >> 2) & 1, (nz >> 1) & 1, nz & 1};
    memset(v, 0, sizeof v); memset(x, 0, sizeof x);
    for (int i = 0; i < 8; i++) { unsigned long long a, b; scanf("%llx %llx", &a, &b); v[i].d[0] = a; v[i].d[1] = b; }
    for (int i = 0; i < 8; i++) { unsigned long long a; scanf("%llx", &a); x[i] = a; }
    T[ti](v, x, f);
    for (int i = 0; i < 8; i++) printf("%016llx %016llx ", (unsigned long long)v[i].d[0], (unsigned long long)v[i].d[1]);
    for (int i = 0; i < 8; i++) printf("%016llx ", (unsigned long long)x[i]);
    printf("%x\n", (f[0] << 3) | (f[1] << 2) | (f[2] << 1) | f[3]);
  }
  return 0; }''')
open(f'{tmp}/t.c', 'w').write('\n'.join(c))
r = subprocess.run(['docker', 'run', '--rm', '--platform', 'linux/amd64', '-v', f'{tmp}:/t', 'stitch_base', 'bash', '-c',
                    'clang-17 -O1 -w -fwrapv -fno-strict-aliasing /t/t.c -o /tmp/t -lm 2>&1 | grep -E "error" | head -20; /tmp/t < /t/in.txt'],
                   capture_output=True, text=True)
lines = [l for l in r.stdout.splitlines() if re.fullmatch(r'[0-9a-f ]+', l.strip())]
if len(lines) != len(cases):
    sys.exit('C side failed:\n' + r.stdout[:3000] + r.stderr[:2000])
bad = {}
for (ti, vs, xs, nzcv), (wv, wx, wf), l in zip(cases, want, lines):
    t = l.split()
    gv = [int(t[2 * i], 16).to_bytes(8, 'little') + int(t[2 * i + 1], 16).to_bytes(8, 'little') for i in range(8)]
    gx = [int(t[16 + i], 16) for i in range(8)]
    kind, op, args = tests[ti]
    flags_matter = op in ('bics', 'adds', 'subs', 'negs', 'ands', 'cmp', 'cmn', 'tst', 'ccmp', 'ccmn')
    if gv != wv or gx != wx or (flags_matter and int(t[24], 16) != wf):
        if ti not in bad:
            d = next((f'v{i}: want {wv[i].hex()} got {gv[i].hex()} (v1={vs[1].hex()} v2={vs[2].hex()} v0={vs[0].hex()})' for i in range(8) if gv[i] != wv[i]), None) or \
                next((f'x{i}: want {wx[i]:x} got {gx[i]:x} (x1={xs[1]:x} x2={xs[2]:x})' for i in range(8) if gx[i] != wx[i]), f'flags want {wf:x} got {t[24]}')
            bad[ti] = [0, d]
        bad[ti][0] += 1
for ti, (kind, op, args) in enumerate(tests):
    if ti in unsup:
        print(f'UNSUPPORTED  {op} {args}: {unsup[ti]}')
    elif ti in bad:
        print(f'MISMATCH     {op} {args}: {bad[ti][0]}/{a_.trials} trials; {bad[ti][1]}')
print(f'{len(tests) - len(bad) - len(unsup)}/{len(tests)} instruction forms match the device ({a_.trials} trials each)')
