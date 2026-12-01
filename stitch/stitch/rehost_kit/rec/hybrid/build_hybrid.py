#!/usr/bin/env python3
"""Swap-in verification build: every rehosted function compiled for arm64 Android as rh_<name>,
loaded INTO a process that runs the ORIGINAL library (libimagecodec.quram.so, a media extractor, ...).

  build_hybrid.py <gen_dir> <orig.so> <out_dir>

- rehosted data accesses (QADDR) point at the original library's live mapping (QURAM_HYBRID)
- every function a rehosted body calls goes through a hidden dispatcher stub whose slot holds
  the ORIGINAL function address by default, or rh_<name> when that function is swapped in
- at load time (hybrid_rt.c) QSWAP=name,name,...|ALL selects the swapped set; the entry of each
  swapped original function is patched with a jump to rh_<name>, so internal calls inside the
  original binary (PLT or direct `bl`) land in the rehosted code too

Swapping ONE function and diffing the decoder output against the pure original isolates that
function's translation; swapping ALL gives the whole rehosted decoder running on real hardware.
"""
import glob, hashlib, os, re, subprocess, sys

gen, orig, out = sys.argv[1:4]
NDK = os.path.expanduser('~/Library/Android/sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin')
CC = f'{NDK}/aarch64-linux-android31-clang'
HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(f'{out}/obj', exist_ok=True)

# original function addresses: exported symbols + Ghidra FUN_<ghidra addr> (image base 0x100000)
dyn = {}
for l in subprocess.run([f'{NDK}/llvm-readelf', '--dyn-syms', '-W', orig], capture_output=True, text=True).stdout.splitlines():
    f = l.split()
    if len(f) >= 8 and f[3] == 'FUNC' and f[6] != 'UND':
        dyn[f[7].split('@')[0]] = (int(f[1], 16), int(f[2]))


# function names / sizes from the Ghidra export (flattened C++ names are not in .dynsym): the runtime refuses to
# patch a function shorter than its 16-byte jump, which would overwrite the next function
ghidra_size, ghidra_addr = {}, {}
_tsv = os.path.join(os.path.dirname(os.path.abspath(gen)), '..', 'export', 'functions.tsv')
if os.path.exists(_tsv):
    for _l in list(open(_tsv))[1:]:
        _c = _l.rstrip('\n').split('\t')
        ghidra_size[int(_c[1], 16) - 0x100000] = int(_c[2])
        ghidra_addr[_c[0]] = int(_c[1], 16) - 0x100000

def orig_addr(name):
    if name in dyn:
        return dyn[name][0]
    if name in ghidra_addr:   # flattened C++ names (android_SAVIExtractor_init_saviff): Ghidra's table
        return ghidra_addr[name]
    # FUN_<ghidra addr>, and flattened names Ghidra disambiguated with the address (android_Sniff_001309b0:
    # a CFI branch thunk gen.py emits in image.S, which the hybrid does not link)
    m = re.fullmatch(r'FUN_([0-9a-f]{8})', name) or re.fullmatch(r'\w+_(00[0-9a-f]{6})', name)
    return int(m[1], 16) - 0x100000 if m else None


# the original is linked by its file name (DT_NEEDED), so the hybrid loads it first and every symbol
# the rehosted code imports resolves through the original's own dependencies. Quram's deps are all
# NDK libraries, so its link can insist on --no-undefined; a system plugin (media extractor) imports
# from platform libraries the NDK has no stubs for (libandroidicu, libstagefright_foundation, ...).
ORIG = os.path.basename(orig)
LINK_EXTRA = ['-Wl,--no-undefined'] if ORIG == 'libimagecodec.quram.so' else ['-lmediandk', '-ldl']   # libc++ (_Znwm, ...) resolves via the original's deps
# the Android runtime's own names (operator_new, rehost_cxa_*, ...) bound to the real libc++ / bionic ones
RT_EXTRA = [] if ORIG == 'libimagecodec.quram.so' else [f'{HERE}/hybrid_android_rt.c']
CFLAGS_ID = 'v2 -mno-outline-atomics'   # bump when the TU compile flags below change
tus, fails = {}, []
for path in sorted(glob.glob(f'{gen}/f_*.c')):
    name = os.path.basename(path)[2:-2]
    if name == '_skipped_stubs':
        continue                      # f__skipped_stubs.c: those stay original in the hybrid
    text = open(path, errors='replace').read()
    m = re.search(r'decompiled from \S+ @ 0x([0-9a-f]+)', text)
    addr = int(m[1], 16) if m else orig_addr(name)
    obj = f'{out}/obj/{name}.o'
    key = hashlib.sha256((text + open(f'{gen}/ghidra_prelude.h').read() + open(f'{gen}/manual_decls.h').read()
                          + CFLAGS_ID).encode()).hexdigest()   # flags too: a flag change must rebuild
    if os.path.exists(obj) and os.path.exists(obj + '.key') and open(obj + '.key').read() == key:
        tus[name] = addr      # unchanged since the last build
        continue
    # -mno-outline-atomics: otherwise __atomic_* in a rehosted body (or in the rehosted outline-atomic
    # helpers themselves) becomes a call to __aarch64_ldadd4_rel & co, which here is the dispatch stub
    r = subprocess.run([CC, '-std=gnu17', '-fsigned-char', '-O1', '-g', '-fPIC', '-w', '-fvisibility=hidden', '-DQURAM_HYBRID',
                        '-mno-outline-atomics',
                        f'-D{name}=rh_{name}', '-Wno-int-conversion', '-Wno-incompatible-pointer-types',
                        '-Wno-incompatible-function-pointer-types', f'-I{gen}', '-c', path, '-o', obj],
                       capture_output=True, text=True)
    if r.returncode:
        fails.append((name, r.stderr.strip().splitlines()[-1:]))
        continue
    open(obj + '.key', 'w').write(key)
    tus[name] = addr

undef = set()
for name in tus:
    nm = subprocess.run([f'{NDK}/llvm-nm', '-u', f'{out}/obj/{name}.o'], capture_output=True, text=True).stdout
    undef |= {l.split()[-1] for l in nm.splitlines() if l.strip()}
targets = sorted({n for n in undef | set(tus) if orig_addr(n) is not None or n in tus})

with open(f'{out}/dispatch.S', 'w') as f:
    f.write('/* generated by build_hybrid.py: call stubs -> qslot_<name> (original or rehosted) */\n')
    for n in targets:
        f.write(f'.text\n.globl {n}\n.hidden {n}\n.type {n},%function\n.p2align 2\n{n}:\n'
                f'  adrp x16, qslot_{n}\n  ldr x16, [x16, :lo12:qslot_{n}]\n  br x16\n'
                f'.data\n.p2align 3\n.globl qslot_{n}\n.hidden qslot_{n}\nqslot_{n}: .quad 0\n')
        if n in tus:   # counting entry for the swapped-in body: proves the function actually ran
            f.write(f'.text\n.globl qentry_{n}\n.hidden qentry_{n}\n.p2align 2\nqentry_{n}:\n'
                    f'  adrp x16, qcnt_{n}\n  add x16, x16, :lo12:qcnt_{n}\n  ldr x17, [x16]\n'
                    f'  add x17, x17, #1\n  str x17, [x16]\n  b rh_{n}\n'
                    f'.data\n.p2align 3\n.globl qcnt_{n}\n.hidden qcnt_{n}\nqcnt_{n}: .quad 0\n')
with open(f'{out}/table.c', 'w') as f:
    f.write('/* generated by build_hybrid.py */\n#include "hybrid.h"\n')
    for n in targets:
        f.write(f'extern void *qslot_{n};\n')
        if n in tus:
            f.write(f'void qentry_{n}(void);\nextern unsigned long qcnt_{n};\n')
    f.write('const struct qsym qsyms[] = {\n')
    for n in targets:
        a = tus.get(n) if n in tus else orig_addr(n)
        size = dyn.get(n, (0, 0))[1] or ghidra_size.get(a, 0)
        f.write(f'  {{"{n}", 0x{a:x}UL, {size}, &qslot_{n}, {"(void *)qentry_" + n if n in tus else "0"}, {"&qcnt_" + n if n in tus else "0"}}},\n')
    f.write('  {0, 0, 0, 0, 0, 0}\n};\n')

objs = [f'{out}/obj/{n}.o' for n in tus]
r = subprocess.run([CC, '-shared', '-fPIC', '-O1', '-g', '-o', f'{out}/libqhybrid.so', f'-I{HERE}',
                    f'{HERE}/hybrid_rt.c', f'{out}/table.c', f'{out}/dispatch.S', *objs, *RT_EXTRA,
                    f'-DHYB_ORIG_NAME="{ORIG}"', f'-L{os.path.dirname(os.path.abspath(orig))}', f'-l:{ORIG}', '-llog', '-lm',
                    *LINK_EXTRA], capture_output=True, text=True)
print(r.stderr[-3000:])
open(f'{out}/functions.txt', 'w').write(''.join(f'{n}\t0x{a:x}\n' for n, a in sorted(tus.items())))
print(f'rehosted TUs compiled for arm64: {len(tus)}, failed: {len(fails)}, dispatch targets: {len(targets)}, link rc={r.returncode}')
for n, e in fails:
    print('  FAIL', n, e)
