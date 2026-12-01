#!/usr/bin/env python3
"""Turn Ghidra's per-function C export into a compilable source tree.

usage: gen.py <export_dir> <closure.txt> <libimagecodec.so> <out_dir> [skip.txt]

  out/f_<name>.c   one translation unit per decompiled function
  out/image.S      the original data image (.rodata .. .bss) via .incbin
  out/fixups.c     re-applies R_AARCH64_RELATIVE relocations at startup: code
                   targets become our recompiled functions (or a trap), data
                   targets become pointers into the image
Functions in skip.txt are left for hand-written replacements (rec/manual/*.c).
"""
import os, re, subprocess, sys

exp, closure_path, so_path, out = sys.argv[1:5]
skip = set(open(sys.argv[5]).read().split()) if len(sys.argv) > 5 else set()
IMG_BASE = 0x100000
os.makedirs(out, exist_ok=True)

closure = set(open(closure_path).read().split())
# override/<name>.c (function text only) replaces Ghidra's output: LLM repairs and ports
override_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'override')
funcs = {}  # name -> (addr, path)
for line in list(open(f'{exp}/functions.tsv'))[1:]:
    name, entry, _, status = line.rstrip('\n').split('\t')
    ov = os.path.join(override_dir, name + '.c')
    if name in closure and os.path.exists(ov):
        funcs[name] = (int(entry, 16), ov)
        skip.discard(name)
    elif name in closure and status == 'ok':
        funcs[name] = (int(entry, 16), f'{exp}/funcs/{name}@{entry}.c')
# library-local copies of C library functions (FORTIFY inline wrappers such as snprintf): calls
# bind to the host libc, which has the same contract
HOST_LIBC = {'sprintf', 'vsnprintf', 'vsprintf', 'printf', 'fprintf', 'memcpy', 'memmove',
             'memset', 'strlen', 'strcpy', 'strncpy', 'strcat', 'strcmp', 'strncmp', 'strchr', 'strrchr'}
for n in HOST_LIBC & set(funcs):
    funcs.pop(n)
skip -= HOST_LIBC
# names that manual_decls.h maps onto libc with a macro are neither generated nor declared
macros = set()
for _h in ('manual_decls.h', 'android_decls.h'):   # android_decls.h: Android C++ layer, if the project has it
    _hp = os.path.join(os.path.dirname(__file__), _h)
    if os.path.exists(_hp):
        macros |= set(re.findall(r'^#define (\w+) \w+\s*$', open(_hp).read(), re.M)) if _h == 'android_decls.h' \
            else set(re.findall(r'^#define (\w+)', open(_hp).read(), re.M))
for m in macros:
    funcs.pop(m, None)
skip -= macros
code_names = set(funcs) | skip  # everything that will exist as a C function

def declares(src, name):
    """src has its own prototype-less declaration of name (a type, then name(); at line start)"""
    return any(m[1] != 'return' for m in re.finditer(r'^\s*(?:extern\s+)?([A-Za-z_]\w*)[\w\s\*]*?\b' + name + r'\s*\(\s*\)\s*;', src, re.M))


def signature(src):
    return src[:src.index('{')].strip()

def return_type(sig, name):
    sig = re.sub(r'/\*.*?\*/', '', sig, flags=re.S)
    sig = re.sub(r'^\s*#.*$', '', sig, flags=re.M)   # LLM replies sometimes start with #include lines
    m = re.search(r'\b' + re.escape(name) + r'\s*\(', sig)
    return ' '.join(sig[:m.start()].split())

# return types of every function we define (manual ones declare their own in manual/decls.h)
def own_signature(src, name):
    """Signature of `name`'s definition (LLM overrides may put static helpers above it)."""
    src = re.sub(r'/\*.*?\*/', '', src, flags=re.S)
    src = re.sub(r'^\s*#.*$', '', src, flags=re.M)
    for m in re.finditer(r'\b' + re.escape(name) + r'\s*\(', src):
        brace, semi = src.find('{', m.end()), src.find(';', m.end())
        if brace != -1 and (semi == -1 or brace < semi):
            start = max(src.rfind('}', 0, m.start()), src.rfind(';', 0, m.start()), src.rfind('\n#', 0, m.start()) + 1 if '\n#' in src[:m.start()] else -1) + 1
            return src[start:brace].strip()
    return signature(src)

ret = {n: return_type(own_signature(open(p).read(), n), n) for n, (_, p) in funcs.items()}

# globals referenced by name in the C (DAT_/PTR_ identifiers carry their address)
gtype = {}
for line in list(open(f'{exp}/globals.tsv'))[1:]:
    addr, sym, typ, ln, dstart = line.rstrip('\n').split('\t')
    gtype[int(addr, 16)] = (typ, int(ln))
CTYPE = {'pointer': 'void *', 'undefined1': 'undefined1', 'undefined2': 'undefined2',
         'undefined4': 'undefined4', 'undefined8': 'undefined8', 'string': 'char', 'byte': 'byte'}
def global_decl(ident):
    addr = int(ident[-8:], 16)
    typ = gtype.get(addr, ('undefined1', 1))[0]
    base = typ.split('[')[0]
    ctype = CTYPE.get(base, 'undefined1')
    # Ghidra names a datum PTR_<target>_<addr> because it holds a pointer; untyped, it would be a byte,
    # and `(&PTR_parse_meta_streaminfo_00114008)[i]` (a handler table) would index bytes, not slots
    if ident.startswith('PTR_') and ctype == 'undefined1':
        ctype = 'void *'
    m = re.fullmatch(r'[\w ]+\[(\d+)\]', typ)
    if m and int(m[1]) > 1 and not ident.startswith('PTR_'):   # array-typed datum: see named_decl
        return f'#define {ident} (*({ctype} (*)[{m[1]}])QADDR(0x{addr:x}))'
    return f'#define {ident} (*({ctype} *)QADDR(0x{addr:x}))'

GLOBAL_RE = re.compile(r'\b(?:_?DAT|PTR|UNK)_(?:\w+_)?[0-9a-f]{8}\b')
# named globals (gQURAMWINK_Error, WINKJ_NATURAL_ORDER, UNK_..., _DAT_...) -> address
named = {}
for line in list(open(f'{exp}/globals.tsv'))[1:]:
    addr, sym, typ, ln, dstart = line.rstrip('\n').split('\t')
    if sym != '-' and not GLOBAL_RE.fullmatch(sym):
        named[sym] = (int(addr, 16), typ)
def named_decl(sym):
    addr, typ = named[sym]
    ctype = CTYPE.get(typ.split('[')[0], 'undefined1')
    # an array-typed datum is an array in the decompiled C too: `tbl + i * 8`, `tbl[i]` and `&tbl` all mean
    # its address. As a scalar lvalue, `*(code **)(smp123d_vld_adata + idx * 8)` added the table's first BYTE.
    m = re.fullmatch(r'[\w ]+\[(\d+)\]', typ)
    if m and int(m[1]) > 1:
        return f'#define {sym} (*({ctype} (*)[{m[1]}])QADDR(0x{addr:x}))'
    return f'#define {sym} (*({ctype} *)QADDR(0x{addr:x}))'


SIMD_SCALAR = re.compile(r'^\s*(undefined1|undefined2)\s+(\w+)\s*$')
SIMD_VEC = re.compile(r'^\s*undefined1\s+(\w+)\s*\[\s*16\s*\]\s*$')

def simd_abi(src, name):
    """Ghidra lists SIMD-register 'parameters' (v0..v7: undefined1/undefined2/undefined1[16])
    before the integer ones. AArch64 passes those in a separate register file, but on x86-64
    char/short and arrays (decayed to pointers) take integer registers and shift every real
    argument. Retype the leading SIMD block so x86-64 also passes it in xmm registers:
    undefined1/undefined2 -> double, undefined1[16] -> quram_v128. Applied only when that block
    contains a [16] vector (unambiguous SIMD), so a genuine leading char parameter is never touched."""
    m = re.search(r'\b' + re.escape(name) + r'\s*\(', src)
    if not m:
        return src
    depth, i = 1, m.end()
    while depth and i < len(src):
        depth += {'(': 1, ')': -1}.get(src[i], 0); i += 1
    params = src[m.end():i - 1].split(',')
    k = 0
    while k < len(params) and (SIMD_SCALAR.match(params[k]) or SIMD_VEC.match(params[k]) or
                               re.match(r'^\s*double\s+\w+\s*$', params[k])):
        k += 1
    if k == 0 or not any(SIMD_VEC.match(p) for p in params[:k]):
        return src
    new = []
    for p in params[:k]:
        if SIMD_VEC.match(p):
            new.append(f'quram_v128 {SIMD_VEC.match(p)[1]}')
        elif SIMD_SCALAR.match(p):
            new.append(f'double {SIMD_SCALAR.match(p)[2]}')
        else:
            new.append(p.strip())
    simd_abi.fixed.append(name)
    return src[:m.end()] + ', '.join(new + [p.strip() for p in params[k:]]) + src[i - 1:]
simd_abi.fixed = []


LOCAL_DECL = re.compile(r'^(\s+)([A-Za-z_][\w ]*?[\w*])\s*(\**)\s*\b((?:local|[a-zA-Z]*Stack)_([0-9a-f]+))\s*(?:\[\s*(\d+)\s*\])?\s*;\s*$')
TYPE_SIZE = {'undefined1': 1, 'byte': 1, 'char': 1, 'uchar': 1, 'bool': 1, 'undefined': 1,
             'undefined2': 2, 'short': 2, 'ushort': 2, 'undefined4': 4, 'int': 4, 'uint': 4, 'float': 4,
             'undefined8': 8, 'long': 8, 'ulong': 8, 'double': 8, 'longlong': 8, 'ulonglong': 8,
             'undefined16': 16}

def unify_frame(src, name):
    """Ghidra splits one stack frame into scalars named after their offset from the entry SP
    (local_2d8 = sp-0x2d8). When the code takes such an address and lets a callee or memset write
    a struct through it, the host compiler's own layout makes that write land on other variables.
    Rebuild the original frame: one 16-aligned byte array, every local_/xxStack_ name a macro for
    its original offset. Only for functions that take &local_ / &xxStack_ addresses."""
    # also: a local ARRAY used as a value (passed / cast / assigned, not just indexed) exposes the
    # frame the same way, e.g. WINKJ_ReadBits((long)auStack_1b8, ...) reading +0x20 of that struct
    arrays = set(re.findall(r'\b((?:local|[a-zA-Z]*Stack)_[0-9a-f]+)\s*\[[0-9a-fx]+\];', src))
    body_only = re.sub(r'^\s+[A-Za-z_][\w \*]*\b(?:local|[a-zA-Z]*Stack)_[0-9a-f]+\s*\[[0-9a-fx]+\];\s*$', '', src, flags=re.M)
    array_escapes = any(re.search(rf'\b{a}\b(?!\s*\[)', body_only) for a in arrays)
    if not re.search(r'&(local|[a-zA-Z]*Stack)_[0-9a-f]+\b', src) and not array_escapes:
        return src
    lines = src.split('\n')
    try:
        body = next(i for i, l in enumerate(lines) if l.strip() == '{')
    except StopIteration:
        return src
    decls, i = [], body + 1
    while i < len(lines) and (lines[i].strip() == '' or re.match(r'^\s+[A-Za-z_][\w \*\[\]]*;\s*$', lines[i])):
        m = LOCAL_DECL.match(lines[i])
        if m:
            ctype = (m[2].strip() + ' ' + m[3]).strip()
            n = int(m[6]) if m[6] else 1
            size = (8 if m[3] else TYPE_SIZE.get(m[2].strip(), 8)) * n
            decls.append((i, m[4], int(m[5], 16), ctype, m[6], size))
        i += 1
    if not decls:
        return src
    top = max(d[2] for d in decls)
    top = (top + 15) & ~15
    defs = []
    for ln, var, off, ctype, arr, size in decls:
        lines[ln] = None
        if arr:
            defs.append(f'#define {var} (({ctype} *)(quram_frame + 0x{top - off:x}))')
        else:
            defs.append(f'#define {var} (*({ctype} *)(quram_frame + 0x{top - off:x}))')
    first = min(d[0] for d in decls)
    lines[first] = f'  unsigned char quram_frame[0x{top:x}] __attribute__((aligned(16)));  /* original frame: sp-0x{top:x}..sp */'
    unify_frame.fixed.append(name)
    head = '/* stack frame rebuilt from Ghidra offsets (gen.py unify_frame) */\n' + '\n'.join(defs) + '\n'
    return head + '\n'.join(l for l in lines if l is not None)
unify_frame.fixed = []

NS_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//[^\n]*|\b(?:[A-Za-z_]\w*::)+(~?[A-Za-z_]\w*)', re.S)
def strip_ns(src):
    """C++ libraries: Ghidra prints imports and class types namespace-qualified
    (android::base::GetBoolProperty, std::nothrow_t). Every recompiled function already has a
    flat C name (FlattenCxxNames), so what is left is an import or a type: keep the last
    component. String literals and comments are left as they are."""
    return NS_RE.sub(lambda m: m.group(1) if m.group(1) else m.group(0), src)

DTOR_CALL_RE = re.compile(r'^(\s*)~([A-Za-z_]\w*)\s*\(', re.M)
def fix_dtor_calls(src):
    """C++ base-class destructor call `Base::~Base(this)` (namespace already stripped to `~Base(this)`)
    as a statement: call the flattened name dtor_Base, the same scheme FlattenCxxNames uses
    (imported ones, e.g. libc++ ~__shared_weak_count, are provided by the host runtime).
    Only at statement start, where `~` cannot be a bitwise NOT whose value is used."""
    return DTOR_CALL_RE.sub(lambda m: f'{m.group(1)}dtor_{m.group(2)}(', src)

TEMPLATE_TYPE_RE = re.compile(r'\b[A-Za-z_]\w*<(?=[^\s<>])[^<>;(){}\n]*?(?:<[^<>;(){}\n]*>[^<>;(){}\n]*?)*(?<=[^\s<])>(?=\s*[*&])')
def fix_template_types(src):
    """C++ template instances Ghidra uses as types (`Vector<String8> *`, layout unknown): byte-addressed
    like the PlaceHolder classes. Only directly before `*`/`&` and with no blank inside the angle
    brackets, which is how Ghidra prints a template-id; a comparison is always printed `a < b`."""
    return TEMPLATE_TYPE_RE.sub('unsigned char', src)

lib_name = os.path.basename(so_path)
FMOV_GPR = re.compile(r'\bfmov\s+[ds]\d+, [xw]\d+')
CVTF_GPR = re.compile(r'\b[su]cvtf\s+[ds]\d+, [xw]\d+')
CAST_RE = re.compile(r'\((double|float)\)(?=\s*[A-Za-z_(])')

def _operand_end(src, i):
    """end of the unary-expression that starts at src[i] (identifier/call/subscript chain or (...))"""
    while src[i] == ' ':
        i += 1
    if src[i] == '(':
        d = 0
        while True:
            d += {'(': 1, ')': -1}.get(src[i], 0); i += 1
            if d == 0:
                break
    else:
        m = re.match(r'[A-Za-z_]\w*', src[i:]); i += m.end()
    while i < len(src) and src[i] in '([' or src[i:i + 2] == '->' or (src[i] == '.' and re.match(r'\.[A-Za-z_]', src[i:i + 2])):
        if src[i] in '([':
            o, c, d = src[i], ')' if src[i] == '(' else ']', 0
            while True:
                d += 1 if src[i] == o else -1 if src[i] == c else 0; i += 1
                if d == 0:
                    break
        else:
            i += 2 if src[i] == '-' else 1
            i += re.match(r'[A-Za-z_]\w*', src[i:]).end()
    return i

def fix_fmov_casts(src, name):
    """(double)x / (float)x -> REHOST_F64/F32 where the machine code moves bits (fmov from a GPR).
    Casts of a call result always; casts of variables only if the function has no int->fp
    conversion instruction at all (then every such cast is an fmov)."""
    if name not in funcs or not CAST_RE.search(src):
        return src
    a = funcs[name][0] - IMG_BASE
    size = _fsize.get(name, 0)
    dis = subprocess.run([_objdump, '-d', '--no-show-raw-insn', f'--start-address={a:#x}',
                          f'--stop-address={a + size:#x}', so_path], capture_output=True, text=True).stdout
    if not FMOV_GPR.search(dis):
        return src
    all_casts = not CVTF_GPR.search(dis)
    out, pos, n = [], 0, 0
    for m in CAST_RE.finditer(src):
        if m.start() < pos:
            continue
        e = _operand_end(src, m.end())
        operand = src[m.end():e]
        is_call = re.match(r'\s*[A-Za-z_]\w*\s*\(', operand) is not None
        if all_casts or is_call:
            out.append(src[pos:m.start()])
            out.append(('REHOST_F64(' if m.group(1) == 'double' else 'REHOST_F32(') + operand.strip() + ')')
            pos = e; n += 1
    out.append(src[pos:])
    if n:
        fix_fmov_casts.fixed.append(name)
    return ''.join(out)
fix_fmov_casts.fixed = []
_fsize = {l.split('\t')[0]: int(l.split('\t')[2]) for l in list(open(f'{exp}/functions.tsv'))[1:]}
# Branch thunks (clang CFI jump-table slots, `b target`): Ghidra renders them as a C call with the
# arguments it could see (android::Sniff's slot lost meta/freeMeta and the return value). They
# are emitted as real tail jumps in image.S instead, so they forward every argument and the result.
_objdump = os.environ.get('OBJDUMP', 'llvm-objdump')
_by_addr = {a: n for n, (a, _) in funcs.items()}
branch_thunks = {}
for _n, (_a, _p) in list(funcs.items()):
    if os.path.dirname(_p) == override_dir:
        continue
    _size = next((int(l.split('\t')[2]) for l in list(open(f'{exp}/functions.tsv'))[1:] if l.split('\t')[0] == _n), 99)
    if _size > 8:
        continue
    _dis = subprocess.run([_objdump, '-d', '--no-show-raw-insn', f'--start-address={_a - IMG_BASE:#x}',
                           f'--stop-address={_a - IMG_BASE + 8:#x}', so_path], capture_output=True, text=True).stdout
    _ins = [l.split(':', 1)[1].strip() for l in _dis.splitlines() if re.match(r'\s+[0-9a-f]+:', l)]
    _ins = [i for i in _ins if not i.startswith('bti')]   # BTI landing pad, then the branch
    _m = re.match(r'b\s+0x([0-9a-f]+)', _ins[0]) if _ins else None
    if _m and int(_m.group(1), 16) + IMG_BASE in _by_addr:
        branch_thunks[_n] = _by_addr[int(_m.group(1), 16) + IMG_BASE]
for _n in branch_thunks:
    funcs.pop(_n)
# C++: Ghidra's demangler creates empty "PlaceHolder" structures for classes whose layout it does
# not know, and indexes them bytewise (this[0x78]); make each a byte type the C compiler accepts
placeholders = []
if os.path.exists(f'{exp}/types.h'):
    placeholders = sorted(set(re.findall(r'^struct ([A-Za-z_]\w*) \{ /\* PlaceHolder Structure \*/', open(f'{exp}/types.h').read(), re.M)))
    with open(f'{out}/cxx_types.h', 'w') as w:
        w.write('/* C++ classes Ghidra only knows by name (PlaceHolder structures): byte-addressed */\n'
                '#ifndef REHOST_CXX_TYPES_H\n#define REHOST_CXX_TYPES_H\n')
        for t in placeholders:
            w.write(f'typedef unsigned char {t};\n')
        w.write('#endif\n')
# Pointer identity against a string: Ghidra prints a reference to a NUL-terminated rodata string
# as a C literal, so `if (p == "")` (AString's kEmptyString sentinel @0x1aff) compares against a
# fresh host literal and is never true. Recover the address from the function's adr / adrp+add
# targets whose bytes are that string; substitute it only when exactly one target matches.
STRCMP_RE = re.compile(r'(?:(==|!=)\s*("(?:[^"\\\n]|\\.)*"))|(?:("(?:[^"\\\n]|\\.)*")\s*(==|!=))')
_so_bytes = open(so_path, 'rb').read()
_loads = [(int(c[2], 16), int(c[1], 16), int(c[5], 16)) for c in (l.split() for l in subprocess.run(
    [os.environ.get('READELF', 'llvm-readelf'), '-lW', so_path], capture_output=True, text=True).stdout.splitlines())
    if c and c[0] == 'LOAD']
def _vbytes(va, n):
    for v, off, fsz in _loads:
        if v <= va and va + n <= v + fsz:
            return _so_bytes[off + va - v: off + va - v + n]
    return None
def _addr_targets(name):
    a = funcs[name][0] - IMG_BASE
    dis = subprocess.run([_objdump, '-d', '--no-show-raw-insn', f'--start-address={a:#x}',
                          f'--stop-address={a + _fsize.get(name, 0):#x}', so_path], capture_output=True, text=True).stdout
    page, out = {}, set()
    for l in dis.splitlines():
        m = re.search(r'\b(adrp?)\s+(x\d+), 0x([0-9a-f]+)', l)
        if m:
            (page.__setitem__(m.group(2), int(m.group(3), 16)) if m.group(1) == 'adrp' else out.add(int(m.group(3), 16)))
            continue
        m = re.search(r'\badd\s+(x\d+), (x\d+), #0x([0-9a-f]+)', l)
        if m and m.group(2) in page:
            out.add(page[m.group(2)] + int(m.group(3), 16))
    return out
def fix_strlit_compare(src, name):
    if name not in funcs or not STRCMP_RE.search(src):
        return src
    targets = None
    def sub(m):
        nonlocal targets
        lit = m.group(2) or m.group(3)
        try:
            want = lit[1:-1].encode().decode('unicode_escape').encode('latin-1') + b'\0'
        except Exception:
            return m.group(0)
        if targets is None:
            targets = _addr_targets(name)
        hits = sorted(t for t in targets if _vbytes(t, len(want)) == want)
        if len(hits) != 1:
            return m.group(0)
        fix_strlit_compare.fixed.append(name)
        ref = f'((char *)QADDR(0x{hits[0] + IMG_BASE:x}))'
        return f'{m.group(1)} {ref}' if m.group(1) else f'{ref} {m.group(4)}'
    return STRCMP_RE.sub(sub, src)
fix_strlit_compare.fixed = []
# Image addresses passed as integers: when the callee's parameter is typed long/int, Ghidra prints
# `sheifd_parse(0x118008,0x21,(int *)0x103a10,...)` with the original image addresses as plain
# constants. A hex literal that equals one of the function's own adr / adrp+add targets is that
# address: rebase it into the image. Function entries are left alone (their host counterpart is the
# rebuilt function, not the original code bytes).
HEXLIT_RE = re.compile(r'(?<![\w.])(?<!QADDR\()(0x[0-9a-f]+)(?![\w.])', re.I)
def fix_addr_literals(src, name):
    if name not in funcs:
        return src
    lits = {int(h, 16) for h in HEXLIT_RE.findall(src)}
    lits = {v for v in lits if IMG_BASE <= v < IMG_BASE + 0x10000000}
    if not lits:
        return src
    entries = {a for a, _ in funcs.values()}
    hit = {t + IMG_BASE for t in _addr_targets(name)} & lits - entries
    if not hit:
        return src
    body = src.find('{')
    def sub(m):
        if int(m.group(1), 16) not in hit:
            return m.group(0)
        fix_addr_literals.fixed += 1
        return f'((long)QADDR({m.group(1)}))'
    return src[:body] + HEXLIT_RE.sub(sub, src[body:]) if body > 0 else src
fix_addr_literals.fixed = 0
# C++ virtual calls: Ghidra prints `(**(code **)(*(long *)OBJ + off))()` with an empty argument list when
# it has no prototype for the slot, but the AArch64 code always passes the object in x0 (ldr x0, obj;
# ldr x8,[x0]; ldr x8,[x8,#off]; blr x8). On the host, `()` hands the callee whatever is in rdi, so a
# deleting destructor frees a wild pointer. Pass OBJ explicitly.
VCALL_HEAD = '(**(code **)('
def _vcall_this(expr):
    depth, cut = 0, None
    for i, c in enumerate(expr):                   # split `vtable + off` at the last top-level ' + '
        depth += c in '([' ; depth -= c in ')]'
        if depth == 0 and expr.startswith(' + ', i):
            cut = i
    base = (expr[:cut] if cut is not None else expr).strip()
    for pre, deref in (('**(long **)', '*(long **)'), ('*(long *)', '')):
        if base.startswith(pre):
            obj = base[len(pre):].strip()
            return f'(void *)({deref}{obj})' if deref else f'(void *)({obj})'
    return None
def fix_vcall_this(src, name):
    out, pos = [], 0
    while True:
        i = src.find(VCALL_HEAD, pos)
        if i < 0:
            break
        j, depth = i + len(VCALL_HEAD), 1
        while j < len(src) and depth:
            depth += src[j] == '('; depth -= src[j] == ')'; j += 1
        # src[i+len(HEAD) : j-1] is the slot expression; the call follows `)` of `(**(code **)(...)`
        if src.startswith(')()', j):
            this = _vcall_this(src[i + len(VCALL_HEAD):j - 1])
            if this:
                out.append(src[pos:j + 2] + this)   # inside the empty `()`
                pos = j + 2
                fix_vcall_this.fixed += 1
                continue
        out.append(src[pos:j]); pos = j
    out.append(src[pos:])
    return ''.join(out)
fix_vcall_this.fixed = 0
# `&stack0xffffffffffffffe0`: Ghidra's name for an address in the caller-visible frame, left undeclared
# when no frame was rebuilt for the function (e.g. RefBase::incStrong's "RefBase used with stack
# pointer argument" check, `(ulong)&stack0x.. ^ obj) > 0xfff`). Any address in this frame serves.
STACKADDR_RE = re.compile(r'&(stack0x[0-9a-f]+)\b')
def fix_stack_addr(src, name):
    def sub(m):
        if re.search(r'\b' + m.group(1) + r'\s*[\[;=]', src):   # declared (a rebuilt frame)
            return m.group(0)
        fix_stack_addr.fixed += 1
        return '((char *)__builtin_frame_address(0))'
    return STACKADDR_RE.sub(sub, src)
fix_stack_addr.fixed = 0
# Lifted callers declare every callee `long f()` and read the whole result register. A recompiled
# callee Ghidra typed bool / byte / short only sets al / ax on x86-64, so `cbnz w0` in the lifted
# caller would test garbage in the upper bits (on arm64 clang happens to extend, which is why the
# swap-in screen cannot see this). Truncate to the callee's declared width at the call.
NARROW_RET = {'bool': 'uint8_t', 'byte': 'uint8_t', 'uchar': 'uint8_t', 'undefined1': 'uint8_t', 'undefined': 'uint8_t',
              'char': 'int8_t', 'ushort': 'uint16_t', 'undefined2': 'uint16_t', 'short': 'int16_t'}
def fix_lifted_narrow_ret(src, name):
    if 'rehost lift' not in src[:400]:
        return src
    for c, r in ret.items():
        t = NARROW_RET.get(r.replace('__thiscall', '').strip())
        if not t or c == name or f'(uint64_t){c}(' not in src:
            continue
        if os.path.exists(f'{override_dir}/{c}.c') and 'rehost lift' in open(f'{override_dir}/{c}.c').read(400):
            continue   # lifted callees return long
        src = src.replace(f'(uint64_t){c}(', f'(uint64_t)(uint32_t)({t}){c}(')
        fix_lifted_narrow_ret.fixed += 1
    return src
fix_lifted_narrow_ret.fixed = 0
THIS_RE = re.compile(r'\bvoid \*this\b')
def fix_this(src, name):
    """`void *this` (class unknown) is dereferenced as the vtable pointer (*this == &vtable):
    type it as a pointer to pointers in the function's own signature, so *this is a void *"""
    sig_end = src.find('{')
    return THIS_RE.sub('void **this', src[:sig_end]) + src[sig_end:] if sig_end > 0 else src
# imported DATA symbols (AMEDIAFORMAT_KEY_MIME, ...): Ghidra writes the value read through the GOT
# slot as _SYM; the host runtime defines SYM itself, and fixups.c points the slot at it
_dsyms = subprocess.run([os.environ.get('READELF', 'llvm-readelf'), '--dyn-syms', '-W', so_path],
                        capture_output=True, text=True).stdout
import_data = sorted({c[7].split('@')[0] for c in (l.split() for l in _dsyms.splitlines())
                      if len(c) >= 8 and c[6] == 'UND' and c[3] == 'OBJECT'})
def import_data_decls(words):
    return ''.join(f'extern char *{d};\n#define _{d} {d}\n' for d in import_data if d in words or '_' + d in words)
skipped_total = 0
EMPTY_ICALL_RE = re.compile(r'\(\*+\(code \*+\)[^;]*\)\(\)')
UNAFF_RE = re.compile(r'\bunaff_\w+')
STRLIT_ARITH_RE = re.compile(r'\(\s*"(?:[^"\\\n]|\\.)*"\s*\+')
empty_icall = []
os.makedirs(f'{out}/skipped', exist_ok=True)
for name, (addr, path) in sorted(funcs.items()):
    src = fix_template_types(fix_dtor_calls(strip_ns(open(path).read())))
    if os.path.dirname(path) != override_dir:
        if placeholders:
            src = fix_this(src, name)
        src = fix_fmov_casts(src, name)
    src = fix_strlit_compare(src, name)
    src = fix_vcall_this(src, name)
    src = fix_stack_addr(src, name)
    src = fix_addr_literals(src, name)
    src = fix_lifted_narrow_ret(src, name)
    # an indirect call Ghidra printed with no arguments (a callback stored in a struct, not the
    # vtable form fix_vcall_this repairs) still passes x0.. on AArch64; the host callee would read
    # whatever is in rdi. Not fixable from the C text: listed for `stitch rehost lift`.
    # Two more shapes with the same remedy: a register Ghidra could not trace (`unaff_w29` used as a
    # table index reads garbage), and a data table addressed relative to a string literal
    # (`*(int *)("sflvd.c" + i * 4 + 0xd)`: on the host the literal is a fresh string, not the image).
    if name not in skip and 'rehost lift' not in src[:200] and not name.startswith('__ubsan_') and (
            EMPTY_ICALL_RE.search(src) or UNAFF_RE.search(src) or STRLIT_ARITH_RE.search(src)):
        empty_icall.append(name)
    idents =sorted(set(GLOBAL_RE.findall(src)))
    words = set(re.findall(r'\b[A-Za-z_]\w*\b', src))
    callees = sorted(words & (code_names - {name}))      # called or taken as a pointer
    # functions still awaiting a port get the same TU, parked where the build ignores it
    with open(f'{out}/skipped/f_{name}.c' if name in skip else f'{out}/f_{name}.c', 'w') as w:
        w.write('#include "ghidra_prelude.h"\n#include "manual_decls.h"\n')
        if placeholders:
            w.write('#include "cxx_types.h"\n')
        for c in callees:
            if declares(src, c):
                continue   # the source declares it itself (LLM ports do)
            if c in ret:   # unprototyped on purpose: Ghidra's arg counts may disagree
                r = ret[c]
                # a void callee whose "result" the caller reads (x0 reused after the call):
                # declare it returning long in this TU so the read compiles
                # (C++ methods carry Ghidra's calling convention: `void __thiscall`)
                if r.replace('__thiscall', '').strip() == 'void' and re.search(r'=\s*(?:\([^()]*\)\s*)?' + re.escape(c) + r'\s*\(', src):
                    r = 'long'
                w.write(f'{r} {c}();\n')
            elif c in skip or c in branch_thunks:   # stub / tail-jump thunk: unprototyped
                w.write(f'long {c}();\n')
        w.write(import_data_decls(words))
        for g in idents:
            w.write(global_decl(g) + '\n')
        for g in sorted((words & set(named)) - set(import_data)):   # imports resolve to the host symbol
            w.write(named_decl(g) + '\n')
        w.write(f'/* decompiled from {lib_name} @ 0x{addr - IMG_BASE:x} */\n')
        # LLM overrides keep Ghidra's offset-named locals (local_190/local_188/local_180 of one 24-byte record
        # handed to a callee that memcpy's 24 bytes), so they get the frame rebuilt too; not lifts (no locals)
        # and not overrides that already carry a rebuilt frame
        keep = os.path.dirname(path) == override_dir and ('quram_frame' in src or 'rehost lift' in src)
        w.write(simd_abi(src if keep else unify_frame(src, name), name))

# functions Ghidra could not decompile: parked TU with every declaration, ported from disassembly
for line in list(open(f'{exp}/functions.tsv'))[1:]:
    name, entry, _, status = line.rstrip('\n').split('\t')
    if name in closure and name in skip and name not in funcs:
        with open(f'{out}/skipped/f_{name}.c', 'w') as w:
            w.write('#include "ghidra_prelude.h"\n#include "manual_decls.h"\n')
            for c in sorted(set(ret) - {name}):
                w.write(f'{ret[c]} {c}();\n')
            w.write(f'/* decompiled from {lib_name} @ 0x{int(entry, 16) - IMG_BASE:x} */\n')
            w.write(f'/* Ghidra could not decompile this function ({status}); port it from the disassembly. */\n')

# data image: everything from the image base to the end of .bss, as one writable blob
blocks = [l.rstrip('\n').split('\t') for l in list(open(f'{exp}/blocks.tsv'))[1:]]
end = 0
img = bytearray()
for name, start, size, init, *_ in blocks:
    if not start[:1].isdigit() and not re.match(r'^[0-9a-f]+$', start):
        continue
    s, n = int(start, 16), int(size)
    if s < IMG_BASE or s >= 0x3ed000:
        continue
    end = max(end, s + n)
img = bytearray(end - IMG_BASE)
for name, start, size, init, *_ in blocks:
    if not re.match(r'^[0-9a-f]+$', start):
        continue
    s, n = int(start, 16), int(size)
    p = f'{exp}/blocks/{start}.bin'
    if IMG_BASE <= s < 0x3ed000 and init == 'true' and os.path.exists(p):
        img[s - IMG_BASE:s - IMG_BASE + n] = open(p, 'rb').read()
open(f'{out}/quram_image.bin', 'wb').write(img)
with open(f'{out}/image.S', 'w') as w:
    w.write('    .data\n    .balign 4096\n    .globl quram_image\nquram_image:\n'
            '    .incbin "quram_image.bin"\n    .space 64\n'
            # image.o is always linked (QADDR references quram_image); this reference makes the
            # linker pull fixups.o out of the static archive too, or its constructor never runs
            '    .data\n    .balign 8\n    .quad quram_fixups_anchor\n    .quad rehost_init_anchor\n    .quad rehost_ext_anchor\n')
    if branch_thunks:
        w.write('    .text\n')
        for t, tgt in sorted(branch_thunks.items()):
            w.write(f'    .globl {t}\n    .p2align 2\n{t}:\n#if defined(__aarch64__)\n    b {tgt}\n'
                    f'#else\n    jmp {tgt}\n#endif\n')

# relocation fixups (offsets/addends are ELF vaddrs; ghidra = vaddr + IMG_BASE)
readelf = os.environ.get('READELF', 'llvm-readelf')
rel = subprocess.run([readelf, '-r', '--wide', so_path], capture_output=True, text=True).stdout
fix = []
for m in re.finditer(r'^([0-9a-f]{16})\s+[0-9a-f]+\s+R_AARCH64_RELATIVE\s+([0-9a-f]+)', rel, re.M):
    fix.append((int(m.group(1), 16), int(m.group(2), 16)))
# Android packs most RELATIVE relocations as DT_RELR (.relr.dyn): readelf lists only the slots;
# the addend is the value already stored in the slot (read it from the file via PT_LOAD)
phdr = subprocess.run([readelf, '-l', '--wide', so_path], capture_output=True, text=True).stdout
loads = [(int(o, 16), int(v, 16), int(fz, 16)) for o, v, fz in
         re.findall(r'^\s*LOAD\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)', phdr, re.M)]
raw = open(so_path, 'rb').read()
def file_u64(va):
    for o, v, fz in loads:
        if v <= va < v + fz:
            return int.from_bytes(raw[o + va - v:o + va - v + 8], 'little')
    return None
relr = rel.split("Relocation section '.relr.dyn'", 1)
if len(relr) == 2:
    body = relr[1].split('\nRelocation section', 1)[0]
    for line in body.splitlines()[2:]:
        cols = line.split()
        slot = cols[-1] if cols and re.fullmatch(r'[0-9a-f]{16}', cols[-1]) else None
        if slot:
            va = int(slot, 16)
            add = file_u64(va)
            if add is not None:
                fix.append((va, add))
# pointers to the library's own exported symbols: target = symbol value + addend
# (value 0 = imported from another library; decompiled C calls those by name)
for m in re.finditer(r'^([0-9a-f]{16})\s+[0-9a-f]+\s+R_AARCH64_(?:ABS64|GLOB_DAT)\s+([0-9a-f]{16})\s+\S+\s+\+\s+([0-9a-f]+)',
                     rel, re.M):
    val = int(m.group(2), 16)
    if val:
        fix.append((int(m.group(1), 16), val + int(m.group(3), 16)))
ext_fix = []   # (slot, imported symbol): GLOB_DAT / ABS64 with value 0
for m in re.finditer(r'^([0-9a-f]{16})\s+[0-9a-f]+\s+R_AARCH64_(?:ABS64|GLOB_DAT)\s+0{16}\s+(\S+)\s+\+\s+([0-9a-f]+)',
                     rel, re.M):
    sym = m.group(2).split('@')[0]
    if re.fullmatch(r'[A-Za-z_]\w*', sym) and int(m.group(3), 16) == 0:
        ext_fix.append((int(m.group(1), 16), sym))
addr2name = {a - IMG_BASE: n for n, (a, _) in funcs.items()}
_entry = {l.split('\t')[0]: int(l.split('\t')[1], 16) for l in list(open(f'{exp}/functions.tsv'))[1:]}
for _t in branch_thunks:
    addr2name[_entry[_t] - IMG_BASE] = _t
for n in skip:  # manual replacements keep the original address for pointer tables
    for line in list(open(f'{exp}/functions.tsv'))[1:]:
        f = line.split('\t')
        if f[0] == n:
            addr2name[int(f[1], 16) - IMG_BASE] = n
# code range = the executable sections (was Quram's .text, hard-coded)
sects = subprocess.run([readelf, '-S', '--wide', so_path], capture_output=True, text=True).stdout
xs = [(int(a, 16), int(a, 16) + int(z, 16)) for a, z, fl in
      re.findall(r'\]\s+\S+\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+\S+\s+(\S+)', sects) if 'X' in fl]
text_lo, text_hi = min(a for a, _ in xs), max(b for _, b in xs)
# pointer-table targets Ghidra made no function for: clang CFI jump-table slots (`bti c; b target`) that a
# vtable / callback table points at. Resolve each to the function it branches to instead of trapping.
_cfi_slot = {}
for _add in sorted({add for _, add in fix if text_lo <= add < text_hi and add not in addr2name}):
    _d = subprocess.run([_objdump, '-d', '--no-show-raw-insn', f'--start-address={_add:#x}', f'--stop-address={_add + 8:#x}', so_path],
                        capture_output=True, text=True).stdout
    _ins = [l.split(':', 1)[1].strip() for l in _d.splitlines() if re.match(r'\s+[0-9a-f]+:', l)]
    _ins = [i for i in _ins if not i.startswith('bti')]
    _m = re.match(r'b\s+0x([0-9a-f]+)', _ins[0]) if _ins else None
    if _m and int(_m.group(1), 16) in addr2name:
        _cfi_slot[_add] = addr2name[int(_m.group(1), 16)]
addr2name.update(_cfi_slot)
with open(f'{out}/fixups.c', 'w') as w:
    w.write('#include "ghidra_prelude.h"\n#include "manual_decls.h"\n' + ('#include "cxx_types.h"\n' if placeholders else '')
            + 'const int quram_fixups_anchor = 1;\n')
    for n in sorted(set(addr2name.values())):
        # the return type is Ghidra's raw text: same template-id rewrite as the function TUs
        w.write(f'extern void {n}();\n' if n not in ret else f'{fix_template_types(ret[n])} {n}();\n')
    w.write('void quram_missing_function(unsigned long vaddr);\n')
    # one trap per missing code target, so a hit names the original address
    for a in sorted({add for _, add in fix if text_lo <= add < text_hi and add not in addr2name}):
        w.write(f'static void trap_{a:x}(void) {{ quram_missing_function(0x{a:x}); }}\n')
    w.write('#define TRAP(va) ((void *)trap_##va)\n')
    w.write('static const struct { unsigned long slot; void *target; } code_fix[] = {\n')
    nfix = ndata = ntrap = 0
    data_fix = []
    for off, add in fix:
        if text_lo <= add < text_hi:
            tgt = addr2name.get(add)
            w.write(f'  {{0x{off:x}, (void *){tgt}}},\n' if tgt else f'  {{0x{off:x}, TRAP({add:x})}},\n')
            nfix += 1; ntrap += tgt is None
        else:
            data_fix.append((off, add)); ndata += 1
    w.write('};\nstatic const struct { unsigned long slot, target; } data_fix[] = {\n')
    for off, add in data_fix:
        w.write(f'  {{0x{off:x}, 0x{add:x}}},\n')
    w.write('};\n'
            '__attribute__((constructor(101))) static void quram_apply_fixups(void) {\n'
            '  for (size_t i = 0; i < sizeof code_fix / sizeof *code_fix; i++)\n'
            '    *(void **)(quram_image + code_fix[i].slot) = code_fix[i].target;\n'
            '  for (size_t i = 0; i < sizeof data_fix / sizeof *data_fix; i++)\n'
            '    *(void **)(quram_image + data_fix[i].slot) = quram_image + data_fix[i].target;\n'
            '}\n')
# Import slots (GOT / ABS64 -> another library's symbol) in a TU of their own: it declares each
# symbol only by address (extern char[]), so it must not see the real prototypes. Renames that
# the decl headers apply to the recompiled code (#define __cxa_pure_virtual rehost_...) apply here too.
renames = {}
for h in ('android_decls.h', 'manual_decls.h'):
    hp = os.path.join(os.path.dirname(os.path.abspath(__file__)), h)
    if os.path.exists(hp):
        renames.update(re.findall(r'^#define (\w+) (\w+)\s*$', open(hp).read(), re.M))
# C++ imports by mangled name -> the runtime's C name; unknown C++ names get a named trap
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import import_names
_flat = {}
for _, x in ext_fix:
    f_ = import_names.flat_name(x) if placeholders else x
    _flat[x] = renames.get(f_, f_) if f_ else None
with open(f'{out}/fixups_ext.c', 'w') as w:
    # anchored from image.S like fixups.c / init_array.c: nothing else references this TU, so a static-archive
    # link would drop it and its constructor, leaving GOT slots for imported data (AMEDIAFORMAT_KEY_*) unset
    w.write('extern unsigned char quram_image[];\nconst int rehost_ext_anchor = 1;\n')
    for sym in sorted({v for v in _flat.values() if v}):
        w.write(f'extern char {sym}[];\n')
    _missing = sorted({x for x, v in _flat.items() if not v})
    if _missing:
        w.write('void quram_missing_import(const char *name);\n')
    for i, x in enumerate(_missing):
        w.write(f'static void ext_missing_{i}(void) {{ quram_missing_import("{x}"); }}\n')
    w.write('static const struct { unsigned long slot; void *target; } ext_fix[] = {\n')
    for off, sym in ext_fix:
        tgt = _flat[sym] or f'ext_missing_{_missing.index(sym)}'
        w.write(f'  {{0x{off:x}, (void *){tgt}}},\n')
    w.write('  {0, 0}};\n'
            '__attribute__((constructor(101))) static void rehost_apply_import_fixups(void) {\n'
            '  for (unsigned long i = 0; ext_fix[i].target; i++)\n'
            '    *(void **)(quram_image + ext_fix[i].slot) = ext_fix[i].target;\n}\n')
# The library's static constructors (.init_array: C++ globals such as ColorUtils' lookup tables)
# run when the original is loaded; run the recompiled ones the same way, in order, after fixups.
_init = re.search(r'\]\s+\.init_array\s+INIT_ARRAY\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)', sects)
init_fns = []
if _init:
    _ia, _isz = int(_init.group(1), 16), int(_init.group(2), 16)
    _slot_tgt = {off: add for off, add in fix}
    for k in range(0, _isz, 8):
        t = _slot_tgt.get(_ia + k)
        if t is not None and addr2name.get(t):
            init_fns.append(addr2name[t])
with open(f'{out}/init_array.c', 'w') as w:
    w.write('/* the original library\'s .init_array, in order (gen.py) */\n')
    for n in init_fns:
        w.write(f'void {n}();\n')
    w.write('const int rehost_init_anchor = 1;\n'
            '__attribute__((constructor(102))) static void rehost_run_init_array(void) {\n')
    for n in init_fns:
        w.write(f'  {n}();\n')
    w.write('}\n')
# Skipped functions (not yet ported) are called directly too: give each a stub that ends the
# execution cleanly via quram_missing_function, like a pointer-table trap, so the library links
# and reaching one is visible with QURAM_LOG=1 instead of being a (false) crash.
entry = {l.split('\t')[0]: int(l.split('\t')[1], 16) for l in list(open(f'{exp}/functions.tsv'))[1:]}
stub_names = sorted(n for n in skip if n in entry)  # skip has overrides removed already
with open(f'{out}/f__skipped_stubs.c', 'w') as w:
    w.write('void quram_missing_function(unsigned long vaddr);\n')
    for n in stub_names:
        w.write(f'long {n}() {{ quram_missing_function(0x{entry[n] - IMG_BASE:x}); return 0; }}\n')
with open(f'{out}/empty_icall.txt', 'w') as w:
    w.write(''.join(n + '\n' for n in empty_icall))
if empty_icall:
    print(f'not expressible from the decompile: argument-less indirect calls, untraced registers, string-relative tables (lift these: rec/gen/empty_icall.txt): {" ".join(empty_icall)}')
print(f'init_array: {" ".join(init_fns) or "-"}')
print(f'branch thunks as tail jumps: {len(branch_thunks)}; fmov casts rewritten in: {" ".join(fix_fmov_casts.fixed) or "-"}')
print(f'generated {len(funcs) - len(skip & set(funcs))} functions, image {len(img)} bytes, '
      f'{nfix} code ptr fixups ({ntrap} to non-recompiled code -> trap, {len(_cfi_slot)} via CFI jump-table slots), {ndata} data ptr fixups, '
      f'{len(stub_names)} skipped-function stubs, SIMD-ABI retyped: {len(simd_abi.fixed)}, frames rebuilt: {len(unify_frame.fixed)}, '
      f'string-literal compares re-anchored: {len(fix_strlit_compare.fixed)}, virtual calls given this: {fix_vcall_this.fixed}')
