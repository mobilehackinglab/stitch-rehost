#!/usr/bin/env python3
"""Instruction-level lifter for hand-written AArch64 NEON leaf kernels -> C (rec/override/<f>.c).

usage: lift_neon.py <export_dir> <lib.so> <function> [<function> ...]

Hand-written NEON (the libjpeg-turbo style IDCT kernels in Quram) is where decompilers and LLM
ports fail: 16-bit lane arithmetic, saturating/rounding narrowing shifts and lane shuffles have
no natural C equivalent, and a "textbook" re-implementation differs on overflow and rounding.
Instead of interpreting the algorithm, each instruction becomes C that performs exactly that
instruction on a modelled register file (v0-v31 as 128-bit lanes, x0-x30, sp, NZ flags), so the
result is faithful by construction. Unsupported instructions abort the lift (no guessing).
The swap-in screen still verifies every lifted function against the original binary.
"""
import os, re, subprocess, sys

exp, lib = sys.argv[1], sys.argv[2]
names = sys.argv[3:]
BASE = 0x100000
OBJDUMP = os.environ.get('OBJDUMP', os.path.expanduser(
    '~/Library/Android/sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-objdump'))
OVR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'override')
info = {}
for line in list(open(f'{exp}/functions.tsv'))[1:]:
    n, e, sz, _ = line.rstrip('\n').split('\t')
    info[n] = (int(e, 16) - BASE, int(sz))

ARR = {'8b': (8, 8), '16b': (16, 8), '4h': (4, 16), '8h': (8, 16), '2s': (2, 32), '4s': (4, 32),
       '1d': (1, 64), '2d': (2, 64)}
FLD = {8: 'b', 16: 'h', 32: 's', 64: 'd'}       # unsigned lane arrays in the qv union
SFLD = {8: 'sb', 16: 'sh', 32: 'ss', 64: 'sd'}  # signed views
UT = {8: 'uint8_t', 16: 'uint16_t', 32: 'uint32_t', 64: 'uint64_t'}
ST = {8: 'int8_t', 16: 'int16_t', 32: 'int32_t', 64: 'int64_t'}


class Unsupported(Exception):
    pass


def imm(t):
    t = t.strip().lstrip('#')
    return int(t, 0)


def xr(t):
    """scalar register operand -> C lvalue/rvalue (64-bit view) and its width"""
    t = t.strip()
    if t in ('xzr', 'wzr'):
        return '0', 64 if t == 'xzr' else 32
    if t == 'sp':
        return 'sp', 64
    m = re.fullmatch(r'([xw])(\d+)', t)
    if not m:
        raise Unsupported(f'register {t}')
    return f'x[{m[2]}]', 64 if m[1] == 'x' else 32


def setx(t, expr):
    r, w = xr(t)
    if r == '0':
        return ''
    return f'{r} = (uint64_t)({expr});' if w == 64 else f'{r} = (uint64_t)(uint32_t)({expr});'


def getx(t):
    r, w = xr(t)
    return r if w == 64 else f'(uint64_t)(uint32_t){r}'


def vreg(t):
    m = re.fullmatch(r'v(\d+)\.(\w+)', t.strip())
    if not m or m[2] not in ARR:
        raise Unsupported(f'vector operand {t}')
    return int(m[1]), ARR[m[2]]


def velem(t):
    m = re.fullmatch(r'v(\d+)\.([bhsd])\[(\d+)\]', t.strip())
    if not m:
        raise Unsupported(f'element operand {t}')
    return int(m[1]), {'b': 8, 'h': 16, 's': 32, 'd': 64}[m[2]], int(m[3])


def split_ops(s):
    out, depth, cur = [], 0, ''
    for ch in s:
        if ch in '{[':
            depth += 1
        elif ch in '}]':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip()); cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def reglist(t):
    regs = [r.strip() for r in t.strip()[1:-1].split(',')]
    return [vreg(r) for r in regs]


def zero_upper(d, n, e):
    return f' v[{d}].d[1] = 0;' if n * e == 64 else ''


def flags_code(w, is_add):
    top = w - 1
    mask = '0xffffffffULL' if w == 32 else '0xffffffffffffffffULL'
    if is_add:
        c = f'(a_ + b_ < a_)' if w == 64 else f'((((uint64_t)(uint32_t)a_ + (uint32_t)b_) >> 32) & 1)'
        v = f'(((~(a_ ^ b_) & (a_ ^ r_)) >> {top}) & 1)'
    else:
        c = f'(a_ >= b_)'
        v = f'((((a_ ^ b_) & (a_ ^ r_)) >> {top}) & 1)'
    return f' fz = ((r_ & {mask}) == 0); fn = (int)((r_ >> {top}) & 1); fc = (int){c}; fv = (int){v};'


COND = {'eq': 'fz', 'ne': '!fz', 'hs': 'fc', 'cs': 'fc', 'lo': '!fc', 'cc': '!fc', 'mi': 'fn', 'pl': '!fn',
        'vs': 'fv', 'vc': '!fv', 'hi': '(fc && !fz)', 'ls': '(!fc || fz)', 'ge': '(fn == fv)', 'lt': '(fn != fv)',
        'gt': '(!fz && fn == fv)', 'le': '(fz || fn != fv)'}


# libm imports: result type, argument types (d double, f float, i int, p pointer / integer register)
FP_IMPORTS = {n: ('d', 'd') for n in ('sin', 'cos', 'tan', 'asin', 'acos', 'atan', 'sinh', 'cosh', 'tanh', 'exp', 'exp2', 'expm1', 'log', 'log2', 'log10',
                                      'log1p', 'sqrt', 'cbrt', 'floor', 'ceil', 'round', 'trunc', 'rint', 'nearbyint', 'fabs')}
FP_IMPORTS.update({n + 'f': ('f', 'f') for n in list(FP_IMPORTS)})
FP_IMPORTS.update({'pow': ('d', 'dd'), 'atan2': ('d', 'dd'), 'fmod': ('d', 'dd'), 'hypot': ('d', 'dd'), 'fmax': ('d', 'dd'), 'fmin': ('d', 'dd'), 'copysign': ('d', 'dd'),
                   'powf': ('f', 'ff'), 'atan2f': ('f', 'ff'), 'fmodf': ('f', 'ff'), 'hypotf': ('f', 'ff'), 'fmaxf': ('f', 'ff'), 'fminf': ('f', 'ff'),
                   'ldexp': ('d', 'di'), 'ldexpf': ('f', 'fi'), 'scalbn': ('d', 'di'), 'scalbnf': ('f', 'fi'), 'frexp': ('d', 'dp'), 'frexpf': ('f', 'fp'),
                   'modf': ('d', 'dp'), 'modff': ('f', 'fp'), 'lrint': ('i', 'd'), 'lrintf': ('i', 'f'), 'lround': ('i', 'd'), 'lroundf': ('i', 'f'),
                   'llrint': ('i', 'd'), 'llround': ('i', 'd'), 'fma': ('d', 'ddd'), 'fmaf': ('f', 'fff'), 'atof': ('d', 'p'), 'strtod': ('d', 'pp'), 'strtof': ('f', 'pp')})
_CT = {'d': 'double', 'f': 'float', 'i': 'long', 'p': 'void *'}


def fp_import_call(callee):
    ret, argt = FP_IMPORTS[callee]
    fi = ii = 0; pre, args_ = [], []
    for k, t in enumerate(argt):
        if t in 'df':
            pre.append(f'{_CT[t]} a{k}_; memcpy(&a{k}_, &v[{fi}], sizeof a{k}_);'); args_.append(f'a{k}_'); fi += 1
        else:
            args_.append(f'({_CT[t]})x[{ii}]'); ii += 1
    proto = f'{_CT[ret]} {callee}({", ".join(_CT[t] for t in argt)});'
    call = f'{callee}({", ".join(args_)})'
    if ret in 'df':
        return f'{{ {proto} {" ".join(pre)} {_CT[ret]} r_ = {call}; memset(&v[0], 0, 16); memcpy(&v[0], &r_, sizeof r_); }}'
    return f'{{ {proto} {" ".join(pre)} x[0] = (uint64_t){call}; }}'


LAST = ['']
JUMPS = [False]
SIGNPAIR = [False]


def lift_one(op, args, addr, lo, hi, labels):
    LAST[0] = f'{addr:x}: {op} {args}'
    a = split_ops(re.sub(r'\s*//.*', '', args))
    if re.fullmatch(r'(ld|st)ur(s?[bhw])?', op):   # unscaled-offset forms behave like ldr/str here
        op = op.replace('ur', 'r', 1)
    # ---------------- scalar ----------------
    if op in ('nop', 'bti', 'prfm', 'paciasp', 'autiasp', 'hint', 'xpaclri', 'pacibsp', 'autibsp'):   # xpaclri strips x30's PAC: the lifted body never uses the raw return address
        return ''
    if op in ('dmb', 'dsb', 'isb'):   # ordering only; the lifted body is one host thread's sequential code
        return '__atomic_thread_fence(__ATOMIC_SEQ_CST);'
    if op in ('lsl', 'lsr', 'asr') and not a[0].startswith('v'):
        _, w = xr(a[0])
        sh = str(imm(a[2])) if a[2].startswith('#') else f'({getx(a[2])} & {w - 1})'
        x = getx(a[1])
        expr = {'lsl': f'({x} << {sh})', 'lsr': f'({x} >> {sh})',
                'asr': f'(uint64_t)((int64_t)({x if w == 64 else f"(int64_t)(int32_t){x}"}) >> {sh})'}[op]
        return setx(a[0], expr)
    if op == 'ror' and not a[0].startswith('v'):
        _, w = xr(a[0])
        sh = f'({imm(a[2]) % w})' if a[2].startswith('#') else f'({getx(a[2])} & {w - 1})'
        x = f'(uint64_t)(uint32_t){getx(a[1])}' if w == 32 else getx(a[1])
        return setx(a[0], f'({{ uint64_t x_ = {x}; unsigned s_ = {sh}; s_ ? ((x_ >> s_) | (x_ << ({w} - s_))) : x_; }})')
    if op in ('and', 'orr', 'eor', 'ands', 'bic', 'bics', 'eon') and not a[0].startswith('v'):
        _, w = xr(a[0])
        rhs = str(imm(a[2])) + 'ULL' if a[2].startswith('#') else getx(a[2])
        if len(a) > 3:
            m = re.fullmatch(r'(lsl|lsr|asr|ror) #(\w+)', a[3]); sh = int(m[2], 0)
            if m[1] == 'ror':
                rr = f'(uint64_t)(uint32_t)({rhs})' if w == 32 else f'(uint64_t)({rhs})'
                rhs = f'({rr} >> {sh % w}) | ({rr} << ({w} - {sh % w}))' if sh % w else rr
            else:
                rhs = {'lsl': f'(({rhs}) << {sh})', 'lsr': f'(({rhs}) >> {sh})',
                       # asr of a W register shifts the 32-bit value (sign bit 31), not its zero-extension
                       'asr': (f'(uint64_t)(uint32_t)((int32_t)({rhs}) >> {sh})' if a[2].strip().startswith('w') else f'(uint64_t)((int64_t)({rhs}) >> {sh})')}[m[1]]
        sym = {'and': '&', 'ands': '&', 'orr': '|', 'eor': '^', 'bic': '& ~', 'bics': '& ~', 'eon': '^ ~'}[op]
        code = f'{{ uint64_t r_ = {getx(a[1])} {sym} ({rhs});' + (' r_ = (uint32_t)r_;' if w == 32 else '')
        if op in ('ands', 'bics'):
            code += f' fz = (r_ == 0); fn = (int)((r_ >> {w - 1}) & 1); fc = 0; fv = 0;'
        return code + ' ' + setx(a[0], 'r_') + ' }'
    if op in ('mul', 'madd', 'msub') and not a[0].startswith('v'):
        prod = f'({getx(a[1])} * {getx(a[2])})'
        if op == 'madd':
            prod = f'({getx(a[3])} + {prod})'
        elif op == 'msub':
            prod = f'({getx(a[3])} - {prod})'
        return setx(a[0], prod)
    if op in ('smaddl', 'umaddl', 'smsubl', 'umsubl', 'smull', 'umull', 'smulh', 'umulh') and not a[0].startswith('v'):
        sg = op[0] == 's'
        cv = (lambda r: f'(int64_t)(int32_t){xr(r)[0]}') if sg else (lambda r: f'(uint64_t)(uint32_t){xr(r)[0]}')
        if op in ('smulh', 'umulh'):
            t = '__int128' if sg else 'unsigned __int128'
            ct = 'int64_t' if sg else 'uint64_t'
            return setx(a[0], f'(uint64_t)((({t})({ct}){getx(a[1])} * ({t})({ct}){getx(a[2])}) >> 64)')
        prod = f'(uint64_t)({cv(a[1])} * {cv(a[2])})'
        if op.endswith('addl'):
            prod = f'({getx(a[3])} + {prod})'
        elif op.endswith('subl'):
            prod = f'({getx(a[3])} - {prod})'
        return setx(a[0], prod)
    if op in ('negs', 'cneg', 'orn', 'rev', 'rev16', 'rev32') and not a[0].startswith('v'):
        _, w = xr(a[0])
        if op == 'negs':
            return f'{{ uint64_t a_ = 0, b_ = {getx(a[1])}, r_ = a_ - b_;' + (' b_ = (uint32_t)b_; r_ = (uint32_t)r_;' if w == 32 else '') + flags_code(w, False) + ' ' + setx(a[0], 'r_') + ' }'
        if op == 'cneg':
            return setx(a[0], f'({COND[a[2]]}) ? 0 - {getx(a[1])} : {getx(a[1])}')
        if op == 'orn':
            return setx(a[0], f'{getx(a[1])} | ~({getx(a[2])})')
        if op == 'rev':
            return setx(a[0], f'__builtin_bswap64({getx(a[1])})' if w == 64 else f'__builtin_bswap32((uint32_t){getx(a[1])})')
        if op == 'rev16':
            v_ = getx(a[1])
            return setx(a[0], f'((({v_}) & 0x00ff00ff00ff00ffULL) << 8) | ((({v_}) >> 8) & 0x00ff00ff00ff00ffULL)')
        return setx(a[0], f'((uint64_t)__builtin_bswap32((uint32_t)({getx(a[1])} >> 32)) << 32) | __builtin_bswap32((uint32_t){getx(a[1])})')
    if op in ('scvtf', 'ucvtf', 'fcvtzs', 'fcvtzu', 'fmov') and not a[0].startswith('v') and not (op == 'fmov' and re.fullmatch(r'[sd]\d+', a[0]) and (a[1].startswith('#') or re.fullmatch(r'[sd]\d+', a[1]))):
        def fr(t):
            m = re.fullmatch(r'([sd])(\d+)', t)
            return (int(m[2]), m[1]) if m else None
        d, s1 = fr(a[0]), fr(a[1])
        if op in ('scvtf', 'ucvtf') and d and s1:
            # scalar SIMD&FP form: the integer is the low 32/64 bits of the source FP register
            ct = {('s', 's'): 'int32_t', ('s', 'd'): 'int64_t', ('u', 's'): 'uint32_t', ('u', 'd'): 'uint64_t'}[(op[0], s1[1])]
            src = f'({ct}){"v[%d].s[0]" % s1[0] if s1[1] == "s" else "v[%d].d[0]" % s1[0]}'
            ft = 'double' if d[1] == 'd' else 'float'
            return f'{{ {ft} f_ = ({ft}){src}; memset(&v[{d[0]}], 0, 16); memcpy(&v[{d[0]}], &f_, sizeof f_); }}'
        if op in ('scvtf', 'ucvtf') and d:
            ct = 'int64_t' if op == 'scvtf' else 'uint64_t'
            _, w = xr(a[1]); src = f'({ct})({"(int32_t)" if w == 32 and op == "scvtf" else ""}{getx(a[1])})'
            ft = 'double' if d[1] == 'd' else 'float'
            return f'{{ {ft} f_ = ({ft}){src}; memset(&v[{d[0]}], 0, 16); memcpy(&v[{d[0]}], &f_, sizeof f_); }}'
        if op in ('fcvtzs', 'fcvtzu') and s1 and not d:
            ft = 'double' if s1[1] == 'd' else 'float'
            _, w = xr(a[0])
            lim = {('s', 32): ('-2147483648.0', '2147483647.0', 'int32_t'), ('s', 64): ('-9223372036854775808.0', '9223372036854775807.0', 'int64_t'),
                   ('u', 32): ('0.0', '4294967295.0', 'uint32_t'), ('u', 64): ('0.0', '18446744073709551615.0', 'uint64_t')}[(op[-1], w)]
            return (f'{{ {ft} f_; memcpy(&f_, &v[{s1[0]}], sizeof f_); {lim[2]} r_ = (f_ != f_) ? 0 : (f_ <= {lim[0]} ? ({lim[2]}){lim[0]} : '
                    f'(f_ >= {lim[1]} ? ({lim[2]})({lim[1]}) : ({lim[2]})f_)); {setx(a[0], "(uint64_t)r_")} }}')
        if op == 'fmov' and d and not s1 and not a[1].startswith('#'):
            return f'{{ uint64_t t_ = {getx(a[1])}; memset(&v[{d[0]}], 0, 16); memcpy(&v[{d[0]}], &t_, {8 if d[1] == "d" else 4}); }}'
        if op == 'fmov' and s1 and not d:
            return setx(a[0], f'({ "v[%d].d[0]" % s1[0] if s1[1] == "d" else "v[%d].s[0]" % s1[0]})')
        if op != 'fmov' and not (op in ('fcvtzs', 'fcvtzu') and d and s1):   # scalar SIMD fcvtz*: handled below
            raise Unsupported(f'{op} {args}')
    if op in ('fmov', 'fmul', 'fadd', 'fsub', 'fdiv', 'fcvt', 'fneg', 'fabs', 'fsqrt', 'fcmp', 'fmadd', 'fmsub', 'fmax', 'fmin', 'fcsel') and re.fullmatch(r'[sdh]\d+', a[0]):
        def fv(t):
            m = re.fullmatch(r'([sd])(\d+)', t); ft = 'double' if m[1] == 'd' else 'float'
            return f'({{ {ft} f_; memcpy(&f_, &v[{m[2]}], sizeof f_); f_; }})', ft, int(m[2])
        def put(t, expr):
            _, ft, r = fv(t)
            return f'{{ {ft} r_ = ({ft})({expr}); memset(&v[{r}], 0, 16); memcpy(&v[{r}], &r_, sizeof r_); }}'
        if a[0][0] == 'h':
            raise Unsupported('half precision')
        if op == 'fcvt' and a[1][0] == 'h':   # IEEE half -> float, exact
            r_, s_ = int(a[0][1:]), int(a[1][1:]); ft = 'double' if a[0][0] == 'd' else 'float'
            return (f'{{ uint16_t h_; memcpy(&h_, &v[{s_}], 2); uint32_t sg_ = (h_ >> 15) & 1, e_ = (h_ >> 10) & 31, m_ = h_ & 1023, o_; '
                    f'if (e_ == 0) {{ if (m_ == 0) o_ = sg_ << 31; else {{ int k_ = 0; while (!(m_ & 1024)) {{ m_ <<= 1; k_++; }} m_ &= 1023; o_ = (sg_ << 31) | ((uint32_t)(113 - k_) << 23) | (m_ << 13); }} }} '
                    f'else if (e_ == 31) o_ = (sg_ << 31) | 0x7f800000u | (m_ << 13) | (m_ ? 0x00400000u : 0); else o_ = (sg_ << 31) | ((e_ + 112) << 23) | (m_ << 13); '
                    f'float f_; memcpy(&f_, &o_, 4); {ft} r_ = ({ft})f_; memset(&v[{r_}], 0, 16); memcpy(&v[{r_}], &r_, sizeof r_); }}')
        if op == 'fmov' and a[1].startswith('#'):
            return put(a[0], float(a[1][1:]))
        if op == 'fmov':
            return put(a[0], fv(a[1])[0]) if re.fullmatch(r'[sd]\d+', a[1]) else f'{{ uint64_t t_ = {getx(a[1])}; memset(&v[{fv(a[0])[2]}], 0, 16); memcpy(&v[{fv(a[0])[2]}], &t_, {8 if a[0][0] == "d" else 4}); }}'
        if op == 'fcsel':   # fcsel d, n, m, cond: whole register copy (bit pattern), no conversion
            return put(a[0], f'({COND[a[3]]}) ? {fv(a[1])[0]} : {fv(a[2])[0]}')
        if op == 'fcmp':
            rhs = '0.0' if a[1].startswith('#') else fv(a[1])[0]
            l_ = fv(a[0])[0]
            return (f'{{ double l_ = {l_}, r_ = {rhs}; if (l_ != l_ || r_ != r_) {{ fn = 0; fz = 0; fc = 1; fv = 1; }} '
                    f'else {{ fn = l_ < r_; fz = l_ == r_; fc = l_ >= r_; fv = 0; }} }}')
        if op in ('fneg', 'fabs', 'fsqrt', 'fcvt'):
            x_ = fv(a[1])[0]
            return put(a[0], {'fneg': f'-{x_}', 'fabs': f'__builtin_fabs({x_})', 'fsqrt': f'({{ double q_ = {x_}; q_ < 0 ? __builtin_nan("") : __builtin_sqrt(q_); }})', 'fcvt': x_}[op])
        if op in ('fmadd', 'fmsub'):
            fma_ = '__builtin_fma' if fv(a[0])[1] == 'double' else '__builtin_fmaf'
            return put(a[0], f'{fma_}({"" if op == "fmadd" else "-"}{fv(a[1])[0]}, {fv(a[2])[0]}, {fv(a[3])[0]})')
        sym = {'fmul': '*', 'fadd': '+', 'fsub': '-', 'fdiv': '/'}.get(op)
        if sym:
            return put(a[0], f'{fv(a[1])[0]} {sym} {fv(a[2])[0]}')
        f1, f2 = fv(a[1])[0], fv(a[2])[0]
        return put(a[0], f'({f1} {">" if op == "fmax" else "<"} {f2} ? {f1} : {f2})')
    if op in ('rev64', 'rev32', 'rev16') and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); grp = int(op[3:]) // e
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = v[{s1}].{FLD[e]}[(i / {grp}) * {grp} + {grp} - 1 - i % {grp}]; v[{d}] = r_; }}'
    if op == 'rbit' and a[0].startswith('v'):   # reverse the bits of each byte
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1])
        return (f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ uint8_t b_ = v[{s1}].b[i], o_ = 0; '
                f'for (int k = 0; k < 8; k++) o_ |= ((b_ >> k) & 1) << (7 - k); r_.b[i] = o_; }} v[{d}] = r_; }}')
    if op == 'ext' and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); s2, _ = vreg(a[2]); k = imm(a[3]); nb = n * e // 8
        return f'{{ uint8_t t_[32]; memcpy(t_, &v[{s1}], {nb}); memcpy(t_ + {nb}, &v[{s2}], {nb}); qv r_ = {{0}}; memcpy(&r_, t_ + {k}, {nb}); v[{d}] = r_; }}'
    if op in ('csel', 'csinc', 'csneg', 'csinv'):
        c = COND[a[3]]
        alt = {'csel': getx(a[2]), 'csinc': f'({getx(a[2])} + 1)', 'csneg': f'(0 - {getx(a[2])})', 'csinv': f'(~{getx(a[2])})'}[op]
        return setx(a[0], f'({c}) ? {getx(a[1])} : {alt}')
    if op in ('cset', 'csetm', 'cinc'):
        c = COND[a[-1]]
        if op == 'cinc':
            return setx(a[0], f'({c}) ? {getx(a[1])} + 1 : {getx(a[1])}')
        return setx(a[0], f'({c}) ? {"1" if op == "cset" else "~0ULL"} : 0')
    if op in ('neg', 'mvn') and not a[0].startswith('v'):
        src = getx(a[1])
        if len(a) > 2:   # shifted operand: neg x25, x11, lsl #3
            m = re.fullmatch(r'(lsl|lsr|asr) #(\w+)', a[2])
            if not m:
                raise Unsupported(f'{op} {args}')
            sh = int(m[2], 0); w32 = a[1].strip().startswith('w')
            src = {'lsl': f'(({src}) << {sh})', 'lsr': f'(({src}) >> {sh})',
                   'asr': f'(uint64_t)(uint32_t)((int32_t)({src}) >> {sh})' if w32 else f'(uint64_t)((int64_t)({src}) >> {sh})'}[m[1]]
        return setx(a[0], f'{"0 -" if op == "neg" else "~"} ({src})')
    if op in ('sxtw', 'sxth', 'sxtb', 'uxtb', 'uxth'):
        t = {'sxtw': '(uint64_t)(int64_t)(int32_t)', 'sxth': '(uint64_t)(int64_t)(int16_t)', 'sxtb': '(uint64_t)(int64_t)(int8_t)',
             'uxtb': '(uint64_t)(uint8_t)', 'uxth': '(uint64_t)(uint16_t)'}[op]
        return setx(a[0], f'{t}{xr(a[1])[0]}')
    if op in ('ubfiz', 'sbfiz', 'sbfx'):
        lsb, wd = imm(a[2]), imm(a[3]); mask = (1 << wd) - 1
        src = getx(a[1])
        if op == 'ubfiz':
            return setx(a[0], f'(({src}) & 0x{mask:x}ULL) << {lsb}')
        if op == 'sbfiz':
            return setx(a[0], f'(uint64_t)(((int64_t)(({src}) << {64 - wd})) >> {64 - wd}) << {lsb}')
        return setx(a[0], f'(uint64_t)(((int64_t)(({src}) << {64 - lsb - wd})) >> {64 - wd})')
    if op == 'movk':
        sh = int(re.fullmatch(r'lsl #(\w+)', a[2])[1], 0) if len(a) > 2 else 0
        r, _ = xr(a[0])
        return setx(a[0], f'({getx(a[0])} & ~(0xffffULL << {sh})) | ((uint64_t){imm(a[1])} << {sh})')
    if op == 'umov':
        r, e, i = velem(a[1])
        return setx(a[0], f'v[{r}].{FLD[e]}[{i}]')
    if op in ('add', 'sub', 'adds', 'subs') and not a[0].startswith('v'):
        src2 = a[2]
        rhs = str(imm(src2)) if src2.startswith('#') else getx(src2)
        if len(a) > 3:
            m = re.fullmatch(r'(lsl|lsr|asr) #(\w+)', a[3])
            me = re.fullmatch(r'(uxtw|sxtw|uxtb|uxth|sxth|sxtb|uxtx|sxtx)(?: #(\w+))?', a[3])
            if m:
                sh = int(m[2], 0)
                rhs = {'lsl': f'(({rhs}) << {sh})', 'lsr': f'(({rhs}) >> {sh})',
                       # asr of a W register shifts the 32-bit value (sign bit 31), not its zero-extension
                       'asr': (f'(uint64_t)(uint32_t)((int32_t)({rhs}) >> {sh})' if a[2].strip().startswith('w') else f'(uint64_t)((int64_t)({rhs}) >> {sh})')}[m[1]]
            elif me:
                ext = {'uxtw': '(uint64_t)(uint32_t)', 'sxtw': '(uint64_t)(int64_t)(int32_t)', 'uxtb': '(uint64_t)(uint8_t)',
                       'uxth': '(uint64_t)(uint16_t)', 'sxth': '(uint64_t)(int64_t)(int16_t)', 'sxtb': '(uint64_t)(int64_t)(int8_t)',
                       'uxtx': '(uint64_t)', 'sxtx': '(uint64_t)'}[me[1]]
                rhs = f'(({ext}({xr(a[2])[0]})) << {int(me[2], 0) if me[2] else 0})'
            else:
                raise Unsupported(f'{op} shift {a[3]}')
        sym = '+' if op.startswith('add') else '-'
        _, w = xr(a[0])
        res = f'(({getx(a[1])}) {sym} ({rhs}))'
        code = f'{{ uint64_t a_ = {getx(a[1])}, b_ = {rhs}, r_ = {res};'
        if w == 32:
            code += ' a_ = (uint32_t)a_; b_ = (uint32_t)b_; r_ = (uint32_t)r_;'
        if op in ('adds', 'subs'):
            code += flags_code(w, op.startswith('add'))
        code += ' ' + setx(a[0], 'r_') + ' }'
        return code
    if op in ('cmp', 'cmn', 'tst'):
        src2 = a[1]
        rhs = str(imm(src2)) if src2.startswith('#') else getx(src2)
        if len(a) > 2:
            m = re.fullmatch(r'(lsl|lsr|asr) #(\w+)', a[2])
            me = re.fullmatch(r'(uxtw|sxtw|uxtb|uxth|sxth|sxtb|uxtx|sxtx)(?: #(\w+))?', a[2])
            if m:
                sh = int(m[2], 0)
                rhs = {'lsl': f'(({rhs}) << {sh})', 'lsr': f'(({rhs}) >> {sh})',
                       # asr of a W register shifts the 32-bit value (sign bit 31), not its zero-extension
                       'asr': (f'(uint64_t)(uint32_t)((int32_t)({rhs}) >> {sh})' if a[1].strip().startswith('w') else f'(uint64_t)((int64_t)({rhs}) >> {sh})')}[m[1]]
            elif me:
                ext = {'uxtw': '(uint64_t)(uint32_t)', 'sxtw': '(uint64_t)(int64_t)(int32_t)', 'uxtb': '(uint64_t)(uint8_t)',
                       'uxth': '(uint64_t)(uint16_t)', 'sxth': '(uint64_t)(int64_t)(int16_t)', 'sxtb': '(uint64_t)(int64_t)(int8_t)',
                       'uxtx': '(uint64_t)', 'sxtx': '(uint64_t)'}[me[1]]
                rhs = f'(({ext}({xr(a[1])[0]})) << {int(me[2], 0) if me[2] else 0})'
            else:
                raise Unsupported(f'{op} shift {a[2]}')
        _, w = xr(a[0])
        if op == 'tst':
            code = f'{{ uint64_t r_ = {getx(a[0])} & ({rhs});' + (' r_ = (uint32_t)r_;' if w == 32 else '')
            return code + f' fz = (r_ == 0); fn = (int)((r_ >> {w - 1}) & 1); fc = 0; fv = 0; }}'
        sym = '+' if op == 'cmn' else '-'
        code = f'{{ uint64_t a_ = {getx(a[0])}, b_ = {rhs}, r_ = a_ {sym} b_;'
        if w == 32:
            code += ' a_ = (uint32_t)a_; b_ = (uint32_t)b_; r_ = (uint32_t)r_;'
        return code + flags_code(w, op == 'cmn') + ' }'
    if op == 'mov' and re.fullmatch(r'[bhsd]\d+', a[0]) and a[1].startswith('v'):   # scalar SIMD register <- one lane, rest zeroed
        r, e, i = velem(a[1])
        return f'{{ {UT[e]} t_ = v[{r}].{FLD[e]}[{i}]; memset(&v[{a[0][1:]}], 0, 16); memcpy(&v[{a[0][1:]}], &t_, {e // 8}); }}'
    if op == 'mov' and not a[0].startswith('v') and a[1].startswith('v'):
        r, e, i = velem(a[1])
        return setx(a[0], f'v[{r}].{FLD[e]}[{i}]')
    if op == 'smov':
        r, e, i = velem(a[1])
        return setx(a[0], f'(uint64_t)(int64_t)v[{r}].{SFLD[e]}[{i}]')
    if op == 'mov' and not a[0].startswith('v'):
        return setx(a[0], str(imm(a[1])) if a[1].startswith('#') else getx(a[1]))
    if op == 'mvn' and not a[0].startswith('v'):
        return setx(a[0], f'~({getx(a[1])})')
    if op == 'ubfx':
        lsb, wd = imm(a[2]), imm(a[3])
        mask = (1 << wd) - 1
        return setx(a[0], f'(({getx(a[1])}) >> {lsb}) & 0x{mask:x}ULL')
    if op == 'adrp':
        t = int(re.match(r'0x([0-9a-f]+)', a[1])[1], 16)
        return setx(a[0], f'(uint64_t)QADDR(0x{t + BASE:x})')
    if op in ('bfi', 'bfxil'):
        lsb, wd = imm(a[2]), imm(a[3]); mask = (1 << wd) - 1
        d, src = getx(a[0]), getx(a[1])
        if op == 'bfi':
            return setx(a[0], f'({d} & ~(0x{mask:x}ULL << {lsb})) | ((({src}) & 0x{mask:x}ULL) << {lsb})')
        return setx(a[0], f'({d} & ~0x{mask:x}ULL) | ((({src}) >> {lsb}) & 0x{mask:x}ULL)')
    if op in ('ccmp', 'ccmn'):
        c = COND[a[3]]; nzcv = imm(a[2])
        rhs = str(imm(a[1])) if a[1].startswith('#') else getx(a[1])
        _, w = xr(a[0])
        sym = '+' if op == 'ccmn' else '-'
        cmpc = f'uint64_t a_ = {getx(a[0])}, b_ = {rhs}, r_ = a_ {sym} b_;' + (' a_ = (uint32_t)a_; b_ = (uint32_t)b_; r_ = (uint32_t)r_;' if w == 32 else '')
        return (f'if ({c}) {{ {cmpc}{flags_code(w, op == "ccmn")} }} else {{ fn = {(nzcv >> 3) & 1}; fz = {(nzcv >> 2) & 1}; '
                f'fc = {(nzcv >> 1) & 1}; fv = {nzcv & 1}; }}')
    if op in ('sdiv', 'udiv'):
        _, w = xr(a[0])
        if op == 'udiv':
            return setx(a[0], f'({getx(a[2])}) ? ({getx(a[1])}) / ({getx(a[2])}) : 0')
        st = 'int64_t' if w == 64 else 'int32_t'
        n_, d_ = f'({st}){xr(a[1])[0]}', f'({st}){xr(a[2])[0]}'
        mn = '(-0x7fffffffffffffffLL - 1)' if w == 64 else '(-0x7fffffff - 1)'
        return setx(a[0], f'({d_} == 0) ? 0 : (({n_} == {mn} && {d_} == -1) ? (uint64_t){n_} : (uint64_t)({n_} / {d_}))')
    if op == 'adr':
        t = int(re.match(r'0x([0-9a-f]+)', a[1])[1], 16)
        return setx(a[0], f'(uint64_t)QADDR(0x{t + BASE:x})')
    if op == 'ldpsw':
        op = 'ldp'; SIGNPAIR[0] = True
    if op in ('ldr', 'str', 'ldrb', 'strb', 'ldrh', 'strh', 'ldrsw', 'ldrsh', 'ldrsb', 'ldur', 'stur', 'ldp', 'stp') and \
            True:
        # [Rn], [Rn, #imm], [Rn, #imm]!, [Rn], #imm, [Rn, Rm{, lsl #s}]
        regs = a[:2] if op in ('ldp', 'stp') else a[:1]
        mem = a[len(regs)]
        post = a[len(regs) + 1] if len(a) > len(regs) + 1 else None
        m = re.fullmatch(r'\[(\w+)(?:, (#-?\w+|[xw]\d+|[xw]zr)(?:, (lsl|uxtw|sxtw|sxtx)(?: #(\d+))?)?)?\](!?)', mem)
        if not m:
            raise Unsupported(f'{op} addressing {mem}')
        b, _ = xr(m[1])
        if m[2] is None:
            off = '0'
        elif m[2].startswith('#'):
            off = str(imm(m[2]))
        else:
            ro = '0' if m[2] in ('xzr', 'wzr') else f'(uint64_t)(int64_t)(int32_t){xr(m[2])[0]}' if m[3] == 'sxtw' else (f'(uint64_t)(uint32_t){xr(m[2])[0]}' if m[3] == 'uxtw' else getx(m[2]))
            off = f'(({ro}) << {m[4] or 0})'
        def width(r):
            if r[0] == 'q': return 16
            if r[0] == 'd' or r[0] == 'x' or r == 'xzr': return 8
            if r[0] == 's' or r[0] == 'w' or r == 'wzr': return 4
            if r[0] == 'h': return 2
            if r[0] == 'b': return 1
            raise Unsupported(r)
        code = f'{{ uint8_t *p_ = (uint8_t *)({b}) + (int64_t)({off});'
        o = 0
        for r in regs:
            if op in ('ldrb', 'strb', 'ldrsb'): w = 1
            elif op in ('ldrh', 'strh', 'ldrsh'): w = 2
            elif op == 'ldrsw' or SIGNPAIR[0]: w = 4
            else: w = width(r)
            if r[0] in 'qdshb' and r[1:].isdigit():
                vr = int(r[1:])
                if op.startswith('ld'):
                    code += f' memset(&v[{vr}], 0, 16); memcpy(&v[{vr}], p_ + {o}, {w});'
                else:
                    code += f' memcpy(p_ + {o}, &v[{vr}], {w});'
            else:
                if op.startswith('ld'):
                    sx = 'int32_t' if SIGNPAIR[0] else {'ldrsw': 'int32_t', 'ldrsh': 'int16_t', 'ldrsb': 'int8_t'}.get(op)
                    ut = {1: 'uint8_t', 2: 'uint16_t', 4: 'uint32_t', 8: 'uint64_t'}[w]
                    code += f' {{ {ut} t_; memcpy(&t_, p_ + {o}, {w}); {setx(r, f"(uint64_t)(int64_t)({sx})t_" if sx else "t_")} }}'
                else:
                    code += f' {{ uint64_t t_ = {getx(r)}; memcpy(p_ + {o}, &t_, {w}); }}'
            o += w
        SIGNPAIR[0] = False
        if m[5] == '!':
            code += f' {b} = (uint64_t)p_;'
        if post:
            code += f' {b} += {imm(post) if post.startswith("#") else getx(post)};'
        return code + ' }'
    if op == 'b' or op.startswith('b.') or op in ('cbnz', 'cbz', 'tbz', 'tbnz'):
        tgt = int(re.search(r'0x([0-9a-f]+)', a[-1])[1], 16)
        if not lo <= tgt < hi and is_island(tgt):
            labels.add(tgt)
            cond = '1' if op == 'b' else (COND[op[2:]] if op.startswith('b.') else (f'{getx(a[0])} {"!=" if op == "cbnz" else "=="} 0' if op in ('cbnz', 'cbz') else f'(({getx(a[0])} >> {imm(a[1])}) & 1) {"!=" if op == "tbnz" else "=="} 0'))
            return f'if ({cond}) goto L_{tgt:x};'
        if op == 'b' and not lo <= tgt < hi:   # tail call
            ann = re.search(r'<([^>+]+)>', args)
            callee = ann[1].split('@')[0] if ann and '@plt' in ann[1] else BYADDR.get(tgt)
            callee = import_name(callee)
            if not callee:
                raise Unsupported(f'tail call to unknown {tgt:#x}')
            if callee in MACROS or ('@plt' in (ann[1] if ann else '') and callee not in BYNAME):
                return f'return ((long (*)(long, long, long, long, long, long, long, long, long, long, long, long, long, long, long, long))(void *)&{imp_ref(callee)})(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0), SARG(1), SARG(2), SARG(3), SARG(4), SARG(5), SARG(6), SARG(7));'
            CALLEES.add(callee)
            return f'return {callee}(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0), SARG(1), SARG(2), SARG(3), SARG(4), SARG(5), SARG(6), SARG(7));'
        if not lo <= tgt < hi:
            raise Unsupported(f'branch out of function to {tgt:#x}')
        labels.add(tgt)
        if op == 'b':
            cond = '1'
        elif op.startswith('b.'):
            cond = COND[op[2:]]
        elif op in ('cbnz', 'cbz'):
            cond = f'{getx(a[0])} {"!=" if op == "cbnz" else "=="} 0'
        else:
            cond = f'(({getx(a[0])} >> {imm(a[1])}) & 1) {"!=" if op == "tbnz" else "=="} 0'
        return f'if ({cond}) goto L_{tgt:x};'
    if op == 'bl':
        m = re.search(r'0x([0-9a-f]+)(?: <([^>]+)>)?', args)
        tgt, ann = int(m[1], 16), m[2] or ''
        callee = ann.split('@')[0] if '@plt' in ann else BYADDR.get(tgt)
        callee = import_name(callee)
        if not callee:
            raise Unsupported(f'call to unknown {tgt:#x} {ann}')
        if callee == '__stack_chk_fail':
            return '__stack_chk_fail();'
        if callee in FP_IMPORTS and '@plt' in ann:   # libm: arguments / result travel in the FP registers
            return fp_import_call(callee)
        if callee == '__android_log_print':   # logging: not observable decoder behaviour
            return 'x[0] = 0;'
        if ('@plt' in ann and callee not in BYNAME) or callee in MACROS:   # libc import: real prototype, call with all 8 arg registers
            return (f'x[0] = (uint64_t)((long (*)(long, long, long, long, long, long, long, long, long, long, long, long, long, long, long, long))(void *)&{imp_ref(callee)})'
                    f'(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0), SARG(1), SARG(2), SARG(3), SARG(4), SARG(5), SARG(6), SARG(7));')
        CALLEES.add(callee)
        return f'x[0] = (uint64_t){callee}(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0), SARG(1), SARG(2), SARG(3), SARG(4), SARG(5), SARG(6), SARG(7));'
    if op == 'mrs' and a[1] == 'TPIDR_EL0':
        return setx(a[0], '(uint64_t)tpidr_el0')
    if op == 'blr' and a[0] != 'x30':
        return f'x[0] = (uint64_t)((long (*)(long, long, long, long, long, long, long, long, long, long, long, long, long, long, long, long))(void *){getx(a[0])})(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0), SARG(1), SARG(2), SARG(3), SARG(4), SARG(5), SARG(6), SARG(7));'
    if op == 'br' and a[0] != 'x30':
        # computed jump (switch jump table): dispatch to the in-function instruction it targets
        JUMPS[0] = True
        return (f'{{ uint64_t t_ = {getx(a[0])} - (uint64_t)QADDR(0x{BASE:x}); JUMP_DISPATCH; '
                f'return ((long (*)(long, long, long, long, long, long, long, long, long, long, long, long, long, long, long, long))(void *){getx(a[0])})(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0), SARG(1), SARG(2), SARG(3), SARG(4), SARG(5), SARG(6), SARG(7)); }}')
    if op in ('blr', 'br', 'ret'):
        if op == 'ret' or (op in ('blr', 'br') and a and a[0] == 'x30'):
            return 'return (long)x[0];'
        raise Unsupported(f'{op} {args}')
    # ---------------- vector loads / stores ----------------
    if op in ('ld2', 'ld3', 'ld4', 'st2', 'st3', 'st4', 'ld1r', 'ld2r'):
        k = int(op[2])
        m = re.fullmatch(r'\{ (.*) \}(?:\[(\d+)\])?', a[0]); mb = re.fullmatch(r'\[(\w+)\]', a[1])
        if not m or not mb:
            raise Unsupported(f'{op} {args}')
        b, _ = xr(mb[1])
        post = ''
        if len(a) > 2:
            post = f' {b} += {imm(a[2])};' if a[2].startswith('#') else f' {b} += {getx(a[2])};'
        if op.endswith('r'):   # load one element and replicate to all lanes
            regs = [vreg(r) for r in m[1].split(',')]
            code = ''
            for j, (r, (n, e)) in enumerate(regs):
                code += f'{{ {UT[e]} t_; memcpy(&t_, (uint8_t *)({b}) + {j * e // 8}, {e // 8}); for (int i = 0; i < {n}; i++) v[{r}].{FLD[e]}[i] = t_;{zero_upper(r, n, e)} }} '
            return code + post
        if m[2] is not None:   # single structure, one lane
            lane = int(m[2])
            els = [re.fullmatch(r'v(\d+)\.([bhsd])', r.strip()) for r in m[1].split(',')]
            e = {'b': 8, 'h': 16, 's': 32, 'd': 64}[els[0][2]]
            code = ''
            for j, mm in enumerate(els):
                r = int(mm[1])
                if op.startswith('ld'):
                    code += f'memcpy(&v[{r}].{FLD[e]}[{lane}], (uint8_t *)({b}) + {j * e // 8}, {e // 8}); '
                else:
                    code += f'memcpy((uint8_t *)({b}) + {j * e // 8}, &v[{r}].{FLD[e]}[{lane}], {e // 8}); '
            return code + post
        regs = [vreg(r) for r in m[1].split(',')]
        n, e = regs[0][1]
        code = '{ '
        if op.startswith('ld'):
            code += ' '.join(f'qv t{j}_ = {{0}};' for j in range(k))
        code += f' for (int i = 0; i < {n}; i++) {{'
        for j, (r, _) in enumerate(regs):
            off = f'(i * {k} + {j}) * {e // 8}'
            if op.startswith('ld'):
                code += f' memcpy(&t{j}_.{FLD[e]}[i], (uint8_t *)({b}) + {off}, {e // 8});'
            else:
                code += f' memcpy((uint8_t *)({b}) + {off}, &v[{r}].{FLD[e]}[i], {e // 8});'
        code += ' }'
        if op.startswith('ld'):
            code += ''.join(f' v[{r}] = t{j}_;' for j, (r, _) in enumerate(regs))
        return code + post + ' }'
    if op in ('ld1', 'st1'):
        lst = a[0]
        m = re.fullmatch(r'\{ (.*) \}(?:\[(\d+)\])?', lst)
        mb = re.fullmatch(r'\[(\w+)\]', a[1])
        if not m or not mb:
            raise Unsupported(f'{op} {args}')
        b, _ = xr(mb[1])
        post = ''
        if len(a) > 2:
            post = f' {b} += {imm(a[2])};' if a[2].startswith('#') else f' {b} += {getx(a[2])};'
        if m[2] is not None:   # single lane
            r, e, i = velem(m[1] + f'[{m[2]}]')
            sz = e // 8
            if op == 'ld1':
                return f'memcpy(&v[{r}].{FLD[e]}[{i}], (void *)({b}), {sz});{post}'
            return f'memcpy((void *)({b}), &v[{r}].{FLD[e]}[{i}], {sz});{post}'
        regs = [vreg(r) for r in m[1].split(',')]
        code, off = '', 0
        for r, (n, e) in regs:
            sz = n * e // 8
            if op == 'ld1':
                code += f'memcpy(&v[{r}], (uint8_t *)({b}) + {off}, {sz});' + (f' v[{r}].d[1] = 0;' if sz == 8 else '') + ' '
            else:
                code += f'memcpy((uint8_t *)({b}) + {off}, &v[{r}], {sz}); '
            off += sz
        return code + post
    # ---------------- vector data processing ----------------
    if op == 'mov' and a[0].startswith('v'):
        if re.fullmatch(r'v\d+\.(16b|8b)', a[0]):
            (d, (n, e)), (s, _) = vreg(a[0]), vreg(a[1])
            return f'{{ qv t_ = v[{s}]; v[{d}] = t_;{zero_upper(d, n, e)} }}'
        rd, ed, idd = velem(a[0])
        if a[1].startswith('v'):
            rs, es, iss = velem(a[1])
            return f'{{ {UT[es]} t_ = v[{rs}].{FLD[es]}[{iss}]; v[{rd}].{FLD[ed]}[{idd}] = t_; }}'
        return f'v[{rd}].{FLD[ed]}[{idd}] = ({UT[ed]})({getx(a[1])});'
    if op == 'dup':
        d, (n, e) = vreg(a[0])
        if a[1].startswith('v'):
            rs, es, iss = velem(a[1])
            return f'{{ {UT[e]} t_ = v[{rs}].{FLD[es]}[{iss}]; for (int i = 0; i < {n}; i++) v[{d}].{FLD[e]}[i] = t_;{zero_upper(d, n, e)} }}'
        return f'{{ {UT[e]} t_ = ({UT[e]})({getx(a[1])}); for (int i = 0; i < {n}; i++) v[{d}].{FLD[e]}[i] = t_;{zero_upper(d, n, e)} }}'
    if op == 'movi' and re.fullmatch(r'd\d+', a[0]):   # scalar 64-bit form: Dd = imm64, upper half zeroed
        r = int(a[0][1:])
        return f'{{ uint64_t t_ = 0x{imm(a[1]) & 0xffffffffffffffff:x}ULL; memset(&v[{r}], 0, 16); memcpy(&v[{r}], &t_, 8); }}'
    if op == 'movi':
        d, (n, e) = vreg(a[0])
        val = imm(a[1])
        if len(a) > 2:
            m = re.fullmatch(r'(lsl|msl) #(\w+)', a[2])
            if not m:
                raise Unsupported(f'movi {args}')
            val = (val << int(m[2], 0)) | ((1 << int(m[2], 0)) - 1 if m[1] == 'msl' else 0)
        if e == 64 and n == 2 and val not in (0,):
            # movi Vd.2d, #imm: each byte of imm is 0x00 or 0xff
            pass
        return f'{{ for (int i = 0; i < {n}; i++) v[{d}].{FLD[e]}[i] = ({UT[e]})0x{val:x}ULL;{zero_upper(d, n, e)} }}'
    if op in ('orr', 'bic') and a[0].startswith('v') and a[1].startswith('#'):
        d, (n, e) = vreg(a[0]); val = imm(a[1])
        if len(a) > 2:
            val <<= int(re.fullmatch(r'lsl #(\w+)', a[2])[1], 0)
        sym = '|' if op == 'orr' else '& ~'
        return f'{{ for (int i = 0; i < {n}; i++) v[{d}].{FLD[e]}[i] = ({UT[e]})(v[{d}].{FLD[e]}[i] {sym} ({UT[e]})0x{val:x}ULL);{zero_upper(d, n, e)} }}'
    if op in ('cmhi', 'cmhs') and a[0].startswith('v'):   # unsigned lane compares, register form
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); s2, _ = vreg(a[2])
        F, T = FLD[e], UT[e]
        rel = '>' if op == 'cmhi' else '>='
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = (v[{s1}].{F}[i] {rel} v[{s2}].{F}[i]) ? ({T})~({T})0 : 0; v[{d}] = r_; }}'
    if op in ('add', 'sub', 'mul', 'and', 'orr', 'eor', 'bic', 'cmeq', 'cmlt', 'cmgt', 'cmge', 'cmle', 'trn1', 'trn2', 'uzp1', 'uzp2', 'mvn'):
        d, (n, e) = vreg(a[0])
        s1, _ = vreg(a[1])
        F, T = FLD[e], UT[e]
        if op == 'mvn':
            return f'{{ qv r_; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T})~v[{s1}].{F}[i]; if ({n * e} == 64) r_.d[1] = 0; v[{d}] = r_; }}'
        if op in ('cmlt', 'cmgt', 'cmge', 'cmle') and a[2].startswith('#'):
            SF = SFLD[e]
            rel = {'cmlt': '<', 'cmgt': '>', 'cmge': '>=', 'cmle': '<='}[op]
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = (v[{s1}].{SF}[i] {rel} 0) ? ({T})~({T})0 : 0; v[{d}] = r_; }}'
        if op == 'cmeq':
            rhs = '0' if a[2].startswith('#') else None
            if rhs is None:
                s2, _ = vreg(a[2]); rhs = f'v[{s2}].{F}[i]'
            else:
                rhs = str(imm(a[2]))
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = (v[{s1}].{F}[i] == ({T}){rhs}) ? ({T})~({T})0 : 0; v[{d}] = r_; }}'
        if op == 'mul' and re.search(r'\[\d+\]$', a[2]):   # by element
            r2, e2, i2 = velem(a[2])
            return f'{{ {T} m_ = v[{r2}].{F}[{i2}]; qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T})((uint64_t)v[{s1}].{F}[i] * m_); v[{d}] = r_; }}'
        s2, _ = vreg(a[2])
        expr = {'add': f'({T})(v[{s1}].{F}[i] + v[{s2}].{F}[i])', 'sub': f'({T})(v[{s1}].{F}[i] - v[{s2}].{F}[i])',
                'mul': f'({T})((uint64_t)v[{s1}].{F}[i] * v[{s2}].{F}[i])', 'and': f'({T})(v[{s1}].{F}[i] & v[{s2}].{F}[i])',
                'orr': f'({T})(v[{s1}].{F}[i] | v[{s2}].{F}[i])', 'eor': f'({T})(v[{s1}].{F}[i] ^ v[{s2}].{F}[i])',
                'bic': f'({T})(v[{s1}].{F}[i] & ~v[{s2}].{F}[i])'}.get(op)
        if expr:
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {expr}; v[{d}] = r_; }}'
        if op in ('trn1', 'trn2'):
            o = 0 if op == 'trn1' else 1
            return (f'{{ qv r_ = {{0}}; for (int i = 0; i < {n // 2}; i++) {{ r_.{F}[2*i] = v[{s1}].{F}[2*i+{o}]; '
                    f'r_.{F}[2*i+1] = v[{s2}].{F}[2*i+{o}]; }} v[{d}] = r_; }}')
        o = 0 if op == 'uzp1' else 1
        return (f'{{ qv r_ = {{0}}; for (int i = 0; i < {n // 2}; i++) {{ r_.{F}[i] = v[{s1}].{F}[2*i+{o}]; '
                f'r_.{F}[i+{n // 2}] = v[{s2}].{F}[2*i+{o}]; }} v[{d}] = r_; }}')
    if op == 'rbit':
        _, w = xr(a[0])
        return setx(a[0], f'(__builtin_bitreverse64({getx(a[1])}) >> {64 - w})')
    if op == 'clz' and not a[0].startswith('v'):
        _, w = xr(a[0])
        return setx(a[0], f'({getx(a[1])}) ? (uint64_t)__builtin_clzll({getx(a[1])}) - {64 - w} : {w}')
    if op in ('clz', 'cnt') and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); F, T = FLD[e], UT[e]
        ex = (f'(v[{s1}].{F}[i] ? (uint64_t)__builtin_clzll((uint64_t)v[{s1}].{F}[i]) - {64 - e} : {e})' if op == 'clz'
              else f'__builtin_popcountll((uint64_t)v[{s1}].{F}[i])')
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T}){ex}; v[{d}] = r_; }}'
    if op == 'addv':
        r = int(re.fullmatch(r'[bhs](\d+)', a[0])[1]); s1, (n, e) = vreg(a[1])
        return f'{{ uint64_t t_ = 0; for (int i = 0; i < {n}; i++) t_ += v[{s1}].{FLD[e]}[i]; qv r_ = {{0}}; r_.{FLD[e]}[0] = ({UT[e]})t_; v[{r}] = r_; }}'
    if op in ('umaxv', 'uminv'):   # unsigned across-lanes reduction into the scalar register
        r = int(re.fullmatch(r'[bhs](\d+)', a[0])[1]); s1, (n, e) = vreg(a[1])
        rel = '>' if op == 'umaxv' else '<'
        return (f'{{ {UT[e]} t_ = v[{s1}].{FLD[e]}[0]; for (int i = 1; i < {n}; i++) if (v[{s1}].{FLD[e]}[i] {rel} t_) t_ = v[{s1}].{FLD[e]}[i]; '
                f'qv r_ = {{0}}; r_.{FLD[e]}[0] = t_; v[{r}] = r_; }}')
    if op in ('addp', 'uhadd', 'mla', 'mls', 'bsl', 'bit', 'bif'):
        if op in ('mla', 'mls') and re.search(r'\[\d+\]$', a[2]):   # by element
            d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); r2, e2, i2 = velem(a[2]); F, T = FLD[e], UT[e]
            sym = '+' if op == 'mla' else '-'
            return (f'{{ {T} m_ = v[{r2}].{F}[{i2}]; qv r_ = v[{d}]; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T})(r_.{F}[i] {sym} (uint64_t)v[{s1}].{F}[i] * m_);'
                    f'{" r_.d[1] = 0;" if n * e == 64 else ""} v[{d}] = r_; }}')
        if op == 'addp' and re.fullmatch(r'd\d+', a[0]):   # scalar: sum of the two 64-bit lanes
            s1, _ = vreg(a[1])
            return f'{{ uint64_t t_ = v[{s1}].d[0] + v[{s1}].d[1]; memset(&v[{a[0][1:]}], 0, 16); v[{a[0][1:]}].d[0] = t_; }}'
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); s2, _ = vreg(a[2]); F, T = FLD[e], UT[e]
        if op == 'addp':
            return (f'{{ qv r_ = {{0}}; for (int i = 0; i < {n // 2}; i++) {{ r_.{F}[i] = ({T})(v[{s1}].{F}[2*i] + v[{s1}].{F}[2*i+1]); '
                    f'r_.{F}[i + {n // 2}] = ({T})(v[{s2}].{F}[2*i] + v[{s2}].{F}[2*i+1]); }} v[{d}] = r_; }}')
        if op == 'uhadd':
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T})(((uint64_t)v[{s1}].{F}[i] + v[{s2}].{F}[i]) >> 1); v[{d}] = r_; }}'
        if op in ('mla', 'mls'):
            sym = '+' if op == 'mla' else '-'
            return f'{{ qv r_ = v[{d}]; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T})(r_.{F}[i] {sym} (uint64_t)v[{s1}].{F}[i] * v[{s2}].{F}[i]);{zero_upper(d, n, e).replace("v[" + str(d) + "]", "r_")} v[{d}] = r_; }}'
        sel = {'bsl': (f'v[{d}]', f'v[{s1}]', f'v[{s2}]'), 'bit': (f'v[{s2}]', f'v[{s1}]', f'v[{d}]'), 'bif': (f'v[{s2}]', f'v[{d}]', f'v[{s1}]')}[op]
        msk, t1, t2 = sel
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < 2; i++) r_.d[i] = ({t1}.d[i] & {msk}.d[i]) | ({t2}.d[i] & ~{msk}.d[i]);{" r_.d[1] = 0;" if n * e == 64 else ""} v[{d}] = r_; }}'
    if op == 'tbl':
        d, (n, e) = vreg(a[0]); tabs = [vreg(r)[0] for r in re.fullmatch(r'\{ (.*) \}', a[1])[1].split(',')]; idx, _ = vreg(a[2])
        nt = len(tabs) * 16
        tb = ' '.join(f'memcpy(tb_ + {16 * j}, &v[{r}], 16);' for j, r in enumerate(tabs))
        return f'{{ uint8_t tb_[{nt}]; {tb} qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.b[i] = v[{idx}].b[i] < {nt} ? tb_[v[{idx}].b[i]] : 0; v[{d}] = r_; }}'
    if op in ('abs', 'neg') and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); F, SF, T = FLD[e], SFLD[e], UT[e]
        ex = f'({T})(v[{s1}].{SF}[i] < 0 ? 0 - (uint64_t)v[{s1}].{F}[i] : v[{s1}].{F}[i])' if op == 'abs' else f'({T})(0 - (uint64_t)v[{s1}].{F}[i])'
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {ex}; v[{d}] = r_; }}'
    if op in ('shll', 'shll2'):
        d, (n, e) = vreg(a[0]); s1, (ns, es) = vreg(a[1]); hi_ = n if op.endswith('2') else 0
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})((uint64_t)v[{s1}].{FLD[es]}[i + {hi_}] << {es}); v[{d}] = r_; }}'
    if op in ('uaddw', 'uaddw2', 'saddw', 'saddw2'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); s2, (n2, e2) = vreg(a[2])
        hi_ = n if op.endswith('2') else 0
        w2 = f'v[{s2}].{FLD[e2]}[i + {hi_}]' if op[0] == 'u' else f'(uint64_t)(int64_t)v[{s2}].{SFLD[e2]}[i + {hi_}]'
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})(v[{s1}].{FLD[e]}[i] + {w2}); v[{d}] = r_; }}'
    if op in ('ushl', 'sshl'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); s2, _ = vreg(a[2]); F, SF, T = FLD[e], SFLD[e], UT[e]
        sv = f'(int)(int8_t)v[{s2}].b[i * {e // 8}]'
        if op == 'ushl':
            ex = f'(({sv}) >= 0 ? (({sv}) >= {e} ? 0 : ({T})((uint64_t)v[{s1}].{F}[i] << ({sv}))) : ((-({sv})) >= {e} ? 0 : ({T})(v[{s1}].{F}[i] >> (-({sv})))))'
        else:
            ex = f'(({sv}) >= 0 ? (({sv}) >= {e} ? 0 : ({T})((uint64_t)v[{s1}].{F}[i] << ({sv}))) : ({T})((int64_t)v[{s1}].{SF}[i] >> ((-({sv})) >= {e} ? {e - 1} : -({sv}))))'
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {ex}; v[{d}] = r_; }}'
    if op in ('shl', 'sshr', 'ushr', 'srshr', 'urshr'):
        d, (n, e) = vreg(a[0]); s, _ = vreg(a[1]); sh = imm(a[2])
        F, SF, T = FLD[e], SFLD[e], UT[e]
        expr = {'shl': f'({T})((uint64_t)v[{s}].{F}[i] << {sh})',
                'sshr': f'({T})((int64_t)v[{s}].{SF}[i] >> {sh})',
                'ushr': f'({T})((uint64_t)v[{s}].{F}[i] >> {sh})',
                'srshr': f'({T})(((int64_t)v[{s}].{SF}[i] + (1LL << ({sh} - 1))) >> {sh})',
                'urshr': f'({T})(((uint64_t)v[{s}].{F}[i] + (1ULL << ({sh} - 1))) >> {sh})'}[op]
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {expr}; v[{d}] = r_; }}'
    if op in ('sshll', 'sshll2', 'ushll', 'ushll2'):
        d, (n, e) = vreg(a[0]); s, (ns, es) = vreg(a[1]); sh = imm(a[2])
        hi_ = n if op.endswith('2') else 0
        src = f'(int64_t)v[{s}].{SFLD[es]}[i + {hi_}]' if op[0] == 's' else f'(uint64_t)v[{s}].{FLD[es]}[i + {hi_}]'
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})((uint64_t)({src}) << {sh}); v[{d}] = r_; }}'
    if op in ('smull', 'smull2', 'smlal', 'smlal2', 'smlsl', 'smlsl2', 'umull', 'umull2', 'umlal', 'umlal2'):
        d, (n, e) = vreg(a[0]); s, (ns, es) = vreg(a[1])
        hi_ = n if op.endswith('2') else 0
        sg = op[0] == 's'
        V = SFLD[es] if sg else FLD[es]
        cast = 'int64_t' if sg else 'uint64_t'
        if re.search(r'\[\d+\]$', a[2]):
            r2, e2, i2 = velem(a[2]); m2 = f'({cast})v[{r2}].{V}[{i2}]'
        else:
            r2, _ = vreg(a[2]); m2 = f'({cast})v[{r2}].{V}[i + {hi_}]'
        prod = f'(({cast})v[{s}].{V}[i + {hi_}] * {m2})'
        base = op.rstrip('2')
        if base.endswith('mull'):
            body = f'r_.{FLD[e]}[i] = ({UT[e]})({prod});'
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {body} v[{d}] = r_; }}'
        sym = '+' if base.endswith('mlal') else '-'
        return f'{{ qv r_ = v[{d}]; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})((uint64_t)r_.{FLD[e]}[i] {sym} (uint64_t)({prod})); v[{d}] = r_; }}'
    if op in ('shrn', 'shrn2', 'rshrn', 'rshrn2', 'sqrshrn', 'sqrshrn2', 'sqshrn', 'sqshrn2',
              'xtn', 'xtn2', 'sqxtn', 'sqxtn2', 'sqxtun', 'sqxtun2'):
        d, (n, e) = vreg(a[0]); s, (ns, es) = vreg(a[1])
        sh = imm(a[2]) if len(a) > 2 else 0
        two = op.endswith('2')
        cnt = ns
        off = cnt if two else 0
        x = f'(int64_t)v[{s}].{SFLD[es]}[i]'
        base = op.rstrip('2')
        if base in ('shrn', 'rshrn', 'xtn'):
            xs = f'(uint64_t)v[{s}].{FLD[es]}[i]'
            val = {'shrn': f'({xs} >> {sh})', 'rshrn': f'(({xs} + (1ULL << ({sh} - 1))) >> {sh})', 'xtn': xs}[base]
            val = f'({UT[e]})({val})'
        else:
            if base == 'sqrshrn':
                w = f'(({x} + (1LL << ({sh} - 1))) >> {sh})'
            elif base == 'sqshrn':
                w = f'({x} >> {sh})'
            else:
                w = x
            if base == 'sqxtun':
                val = f'({UT[e]})(({w}) < 0 ? 0 : (({w}) > {(1 << e) - 1} ? {(1 << e) - 1} : ({w})))'
            else:
                mx, mn = (1 << (e - 1)) - 1, -(1 << (e - 1))
                val = f'({UT[e]})(({w}) > {mx} ? {mx} : (({w}) < {mn} ? {mn} : ({w})))'
        keep = f'qv r_ = v[{d}];' if two else 'qv r_ = {0};'
        return f'{{ {keep} for (int i = 0; i < {cnt}; i++) r_.{FLD[e]}[i + {off}] = {val}; v[{d}] = r_; }}'
    # ---------------- more scalar forms ----------------
    if op == 'adc':
        return setx(a[0], f'{getx(a[1])} + {getx(a[2])} + (uint64_t)fc')
    if op == 'cinv':
        return setx(a[0], f'({COND[a[2]]}) ? ~({getx(a[1])}) : {getx(a[1])}')
    if op == 'mneg':
        return setx(a[0], f'0 - ({getx(a[1])} * {getx(a[2])})')
    if op == 'extr':
        _, w = xr(a[0]); lsb = imm(a[3])
        if w == 32:
            return setx(a[0], f'((((uint64_t)(uint32_t){xr(a[1])[0]} << 32) | (uint32_t){xr(a[2])[0]}) >> {lsb})')
        return setx(a[0], f'({getx(a[2])} >> {lsb}) | ({getx(a[1])} << {64 - lsb})' if lsb else getx(a[2]))
    if op in ('wfe', 'sevl', 'wfi', 'yield'):
        return ''
    if op in ('ldaxr', 'ldxr', 'ldar', 'ldarb', 'ldaxrb', 'ldxrb', 'ldarh', 'stlxr', 'stxr', 'stlr', 'stlrb', 'stlxrb', 'stxrb'):
        # exclusive / ordered accesses: the lifted body is one host thread's sequential code, so a plain
        # access; a store-exclusive always succeeds (status 0)
        st = op.startswith('st'); ex = 'x' in op[2:]
        regs = a[:2] if st and ex else a[:1]
        mb = re.fullmatch(r'\[(\w+)\]', a[len(regs)])
        if not mb:
            raise Unsupported(f'{op} {args}')
        b, _ = xr(mb[1]); r = regs[-1]; _, w = xr(r)
        sz = 1 if op.rstrip('b') != op else (2 if op.endswith('h') else w // 8)
        if st:
            return f'{{ uint64_t t_ = {getx(r)}; memcpy((void *)({b}), &t_, {sz}); }}' + (' ' + setx(regs[0], '0') if ex else '')
        return f'{{ uint64_t t_ = 0; memcpy(&t_, (void *)({b}), {sz}); {setx(r, "t_")} }}'
    _fs = lambda t: re.fullmatch(r'([sd])(\d+)', t.strip())
    if op in ('fmaxnm', 'fminnm', 'fccmp', 'fcvtas', 'fcvtzs', 'fcvtzu', 'fcvtms', 'fcvtps', 'fcvtns', 'frintm', 'frintp', 'frintz', 'frinta', 'frintn', 'frintx', 'fnmul', 'fabd') and _fs(a[0] if op not in ('fcvtas', 'fcvtms', 'fcvtps', 'fcvtns') else a[1]):
        def fv(t):
            m = _fs(t); ft = 'double' if m[1] == 'd' else 'float'
            return f'({{ {ft} f_; memcpy(&f_, &v[{m[2]}], sizeof f_); f_; }})', ft, int(m[2])
        def put(t, expr):
            _, ft, r = fv(t)
            return f'{{ {ft} r_ = ({ft})({expr}); memset(&v[{r}], 0, 16); memcpy(&v[{r}], &r_, sizeof r_); }}'
        if op in ('fmaxnm', 'fminnm'):
            rel = '>' if op == 'fmaxnm' else '<'
            pick = '(__builtin_signbit(a_) ? b_ : a_)' if op == 'fmaxnm' else '(__builtin_signbit(a_) ? a_ : b_)'
            ft = fv(a[0])[1]
            return put(a[0], f'({{ {ft} a_ = {fv(a[1])[0]}, b_ = {fv(a[2])[0]}; a_ != a_ ? b_ : (b_ != b_ ? a_ : (a_ {rel} b_ ? a_ : (b_ {rel} a_ ? b_ : {pick}))); }})')
        if op == 'fccmp':
            nzcv = imm(a[2])
            return (f'if ({COND[a[3]]}) {{ double l_ = {fv(a[0])[0]}, r_ = {fv(a[1])[0]}; if (l_ != l_ || r_ != r_) {{ fn = 0; fz = 0; fc = 1; fv = 1; }} '
                    f'else {{ fn = l_ < r_; fz = l_ == r_; fc = l_ >= r_; fv = 0; }} }} else {{ fn = {(nzcv >> 3) & 1}; fz = {(nzcv >> 2) & 1}; fc = {(nzcv >> 1) & 1}; fv = {nzcv & 1}; }}')
        if op in ('fnmul', 'fabd'):
            return put(a[0], f'-({fv(a[1])[0]} * {fv(a[2])[0]})' if op == 'fnmul' else f'__builtin_fabs((double){fv(a[1])[0]} - (double){fv(a[2])[0]})')
        if op.startswith('frint'):
            fn_ = {'frintm': '__builtin_floor', 'frintp': '__builtin_ceil', 'frintz': '__builtin_trunc', 'frinta': '__builtin_round',
                   'frintn': '__builtin_roundeven', 'frintx': '__builtin_rint'}[op]
            return put(a[0], f'{fn_}((double){fv(a[1])[0]})')
        # float -> integer, saturating, NaN -> 0; destination a general register or (scalar SIMD form) the FP register
        src = a[1]; ft = fv(src)[1]
        rnd = {'fcvtas': '__builtin_round', 'fcvtms': '__builtin_floor', 'fcvtps': '__builtin_ceil', 'fcvtns': '__builtin_roundeven'}.get(op, '__builtin_trunc')
        if _fs(a[0]):
            w = 64 if a[0][0] == 'd' else 32
        else:
            _, w = xr(a[0])
        sg = op[-1] == 's'
        lim = {(True, 32): ('-2147483648.0', '2147483647.0', 'int32_t'), (True, 64): ('-9223372036854775808.0', '9223372036854775807.0', 'int64_t'),
               (False, 32): ('0.0', '4294967295.0', 'uint32_t'), (False, 64): ('0.0', '18446744073709551615.0', 'uint64_t')}[(sg, w)]
        mx = {'int32_t': '0x7fffffff', 'int64_t': '0x7fffffffffffffffLL', 'uint32_t': '0xffffffffu', 'uint64_t': '0xffffffffffffffffULL'}[lim[2]]
        mn = {'int32_t': '(-0x7fffffff - 1)', 'int64_t': '(-0x7fffffffffffffffLL - 1)', 'uint32_t': '0', 'uint64_t': '0'}[lim[2]]
        conv = (f'double f_ = {rnd}((double){fv(src)[0]}); {lim[2]} r_ = (f_ != f_) ? 0 : (f_ <= {lim[0]} ? {mn} : (f_ >= {lim[1]} ? {mx} : ({lim[2]})f_));')
        if _fs(a[0]):
            return f'{{ {conv} memset(&v[{a[0][1:]}], 0, 16); memcpy(&v[{a[0][1:]}], &r_, {w // 8}); }}'
        return f'{{ {conv} {setx(a[0], "(uint64_t)r_")} }}'
    # ---------------- more vector forms ----------------
    def _fl(e):
        if e not in (32, 64):
            raise Unsupported(f'{op} {args}')
        return 'float' if e == 32 else 'double'
    if op in ('fadd', 'fsub', 'fmul', 'fdiv', 'fmaxnm', 'fminnm', 'fmax', 'fmin', 'fcmgt', 'fcmge', 'fcmeq', 'fcmlt', 'fcmle', 'fabd', 'fmla', 'fmls') and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); F, T = FLD[e], UT[e]; ft = _fl(e); sz = e // 8
        ld = lambda src, nm: f'{ft} {nm}; memcpy(&{nm}, &{src}, {sz});'
        if a[2].startswith('#'):   # compare against zero
            rel = {'fcmgt': '>', 'fcmge': '>=', 'fcmeq': '==', 'fcmlt': '<', 'fcmle': '<='}[op]
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ {ld(f"v[{s1}].{F}[i]", "a_")} r_.{F}[i] = (a_ {rel} 0) ? ({T})~({T})0 : 0; }} v[{d}] = r_; }}'
        if re.search(r'\[\d+\]$', a[2]):
            r2, e2, i2 = velem(a[2]); b_src = f'v[{r2}].{F}[{i2}]'
        else:
            s2, _ = vreg(a[2]); b_src = f'v[{s2}].{F}[i]'
        body = f'{ld(f"v[{s1}].{F}[i]", "a_")} {ld(b_src, "b_")}'
        if op in ('fcmgt', 'fcmge', 'fcmeq'):
            rel = {'fcmgt': '>', 'fcmge': '>=', 'fcmeq': '=='}[op]
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ {body} r_.{F}[i] = (a_ {rel} b_) ? ({T})~({T})0 : 0; }} v[{d}] = r_; }}'
        if op in ('fmla', 'fmls'):
            fma_ = '__builtin_fma' if e == 64 else '__builtin_fmaf'
            return (f'{{ qv r_ = v[{d}]; for (int i = 0; i < {n}; i++) {{ {body} {ld(f"v[{d}].{F}[i]", "c_")} {ft} o_ = {fma_}({"" if op == "fmla" else "-"}a_, b_, c_); memcpy(&r_.{F}[i], &o_, {sz}); }}'
                    f'{" r_.d[1] = 0;" if n * e == 64 else ""} v[{d}] = r_; }}')
        ex = {'fadd': 'a_ + b_', 'fsub': 'a_ - b_', 'fmul': 'a_ * b_', 'fdiv': 'a_ / b_', 'fabd': f'({ft})__builtin_fabs((double)a_ - (double)b_)',
              'fmax': '(a_ != a_ || b_ != b_) ? (a_ != a_ ? a_ : b_) : (a_ > b_ ? a_ : (b_ > a_ ? b_ : (__builtin_signbit(a_) ? b_ : a_)))',
              'fmin': '(a_ != a_ || b_ != b_) ? (a_ != a_ ? a_ : b_) : (a_ < b_ ? a_ : (b_ < a_ ? b_ : (__builtin_signbit(a_) ? a_ : b_)))',
              'fmaxnm': 'a_ != a_ ? b_ : (b_ != b_ ? a_ : (a_ > b_ ? a_ : (b_ > a_ ? b_ : (__builtin_signbit(a_) ? b_ : a_))))',
              'fminnm': 'a_ != a_ ? b_ : (b_ != b_ ? a_ : (a_ < b_ ? a_ : (b_ < a_ ? b_ : (__builtin_signbit(a_) ? a_ : b_))))'}[op]
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ {body} {ft} o_ = {ex}; memcpy(&r_.{F}[i], &o_, {sz}); }} v[{d}] = r_; }}'
    if op in ('fneg', 'fabs', 'fsqrt', 'scvtf', 'ucvtf', 'fcvtzs', 'fcvtzu', 'frintm', 'frintp', 'frintz', 'frinta', 'frintn') and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); F, SF, T = FLD[e], SFLD[e], UT[e]; ft = _fl(e); sz = e // 8
        if len(a) > 2:
            raise Unsupported(f'{op} {args}')   # fixed-point forms
        if op in ('scvtf', 'ucvtf'):
            src = f'v[{s1}].{SF if op == "scvtf" else F}[i]'
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ {ft} o_ = ({ft}){src}; memcpy(&r_.{F}[i], &o_, {sz}); }} v[{d}] = r_; }}'
        if op in ('fcvtzs', 'fcvtzu'):
            sg = op == 'fcvtzs'; it = (ST if sg else UT)[e]
            lo_, hi_ = {(True, 32): ('-2147483648.0', '2147483647.0'), (True, 64): ('-9223372036854775808.0', '9223372036854775807.0'),
                        (False, 32): ('0.0', '4294967295.0'), (False, 64): ('0.0', '18446744073709551615.0')}[(sg, e)]
            mn = ('(-0x7fffffff - 1)' if e == 32 else '(-0x7fffffffffffffffLL - 1)') if sg else '0'
            mx = {(True, 32): '0x7fffffff', (True, 64): '0x7fffffffffffffffLL', (False, 32): '0xffffffffu', (False, 64): '0xffffffffffffffffULL'}[(sg, e)]
            return (f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ {ft} a_; memcpy(&a_, &v[{s1}].{F}[i], {sz}); double f_ = __builtin_trunc((double)a_); '
                    f'r_.{F}[i] = ({T})(({it})((f_ != f_) ? 0 : (f_ <= {lo_} ? {mn} : (f_ >= {hi_} ? {mx} : ({it})f_)))); }} v[{d}] = r_; }}')
        fn_ = {'fneg': '-a_', 'fabs': f'({ft})__builtin_fabs((double)a_)', 'fsqrt': f'({ft})__builtin_sqrt((double)a_)' if e == 64 else '__builtin_sqrtf(a_)',
               'frintm': f'({ft})__builtin_floor((double)a_)', 'frintp': f'({ft})__builtin_ceil((double)a_)', 'frintz': f'({ft})__builtin_trunc((double)a_)',
               'frinta': f'({ft})__builtin_round((double)a_)', 'frintn': f'({ft})__builtin_roundeven((double)a_)'}[op]
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) {{ {ft} a_; memcpy(&a_, &v[{s1}].{F}[i], {sz}); {ft} o_ = {fn_}; memcpy(&r_.{F}[i], &o_, {sz}); }} v[{d}] = r_; }}'
    if op in ('fcvtl', 'fcvtl2', 'fcvtn', 'fcvtn2'):
        d, (n, e) = vreg(a[0]); s1, (ns, es) = vreg(a[1])
        if (e, es) == (64, 32) and op.startswith('fcvtl'):
            off = 2 if op.endswith('2') else 0
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < 2; i++) {{ float a_; memcpy(&a_, &v[{s1}].s[i + {off}], 4); double o_ = (double)a_; memcpy(&r_.d[i], &o_, 8); }} v[{d}] = r_; }}'
        if (e, es) == (32, 64) and op.startswith('fcvtn'):
            off = 2 if op.endswith('2') else 0
            keep = f'qv r_ = v[{d}];' if off else 'qv r_ = {0};'
            return f'{{ {keep} for (int i = 0; i < 2; i++) {{ double a_; memcpy(&a_, &v[{s1}].d[i], 8); float o_ = (float)a_; memcpy(&r_.s[i + {off}], &o_, 4); }} v[{d}] = r_; }}'
        raise Unsupported(f'{op} {args}')
    if op == 'fmov' and a[0].startswith('v') and a[1].startswith('#'):
        d, (n, e) = vreg(a[0]); ft = _fl(e)
        return f'{{ {ft} o_ = ({ft}){float(a[1][1:])!r}; qv r_ = {{0}}; for (int i = 0; i < {n}; i++) memcpy(&r_.{FLD[e]}[i], &o_, {e // 8}); v[{d}] = r_; }}'
    if op == 'mvni':
        d, (n, e) = vreg(a[0]); val = imm(a[1])
        if len(a) > 2:
            m = re.fullmatch(r'(lsl|msl) #(\w+)', a[2])
            if not m:
                raise Unsupported(f'mvni {args}')
            val = (val << int(m[2], 0)) | ((1 << int(m[2], 0)) - 1 if m[1] == 'msl' else 0)
        return f'{{ for (int i = 0; i < {n}; i++) v[{d}].{FLD[e]}[i] = ({UT[e]})~0x{val:x}ULL;{zero_upper(d, n, e)} }}'
    if op in ('orn', 'cmtst', 'smax', 'smin', 'umax', 'umin', 'shadd', 'shsub', 'uhsub', 'urhadd', 'srhadd', 'sabd', 'uabd', 'sqadd', 'sqsub', 'uqadd', 'uqsub',
              'sqdmulh', 'sqrdmulh', 'zip1', 'zip2', 'cmhi', 'cmhs') and a[0].startswith('v') and not a[2].startswith('#'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); F, SF, T, S = FLD[e], SFLD[e], UT[e], ST[e]
        if re.search(r'\[\d+\]$', a[2]):
            r2, e2, i2 = velem(a[2]); B, SB = f'v[{r2}].{F}[{i2}]', f'v[{r2}].{SF}[{i2}]'
        else:
            s2, _ = vreg(a[2]); B, SB = f'v[{s2}].{F}[i]', f'v[{s2}].{SF}[i]'
        A, SA = f'v[{s1}].{F}[i]', f'v[{s1}].{SF}[i]'
        smx, smn = (1 << (e - 1)) - 1, -(1 << (e - 1))
        I = '__int128'
        if op in ('zip1', 'zip2'):
            o = 0 if op == 'zip1' else n // 2
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n // 2}; i++) {{ r_.{F}[2*i] = v[{s1}].{F}[i + {o}]; r_.{F}[2*i+1] = v[{s2}].{F}[i + {o}]; }} v[{d}] = r_; }}'
        ex = {'orn': f'({T})({A} | ~{B})', 'cmtst': f'(({A} & {B}) != 0) ? ({T})~({T})0 : 0',
              'smax': f'({T})({SA} > {SB} ? {SA} : {SB})', 'smin': f'({T})({SA} < {SB} ? {SA} : {SB})',
              'umax': f'({A} > {B} ? {A} : {B})', 'umin': f'({A} < {B} ? {A} : {B})',
              'shadd': f'({T})((({I}){SA} + ({I}){SB}) >> 1)', 'shsub': f'({T})((({I}){SA} - ({I}){SB}) >> 1)',
              'uhsub': f'({T})((({I}){A} - ({I}){B}) >> 1)', 'urhadd': f'({T})((({I}){A} + ({I}){B} + 1) >> 1)', 'srhadd': f'({T})((({I}){SA} + ({I}){SB} + 1) >> 1)',
              'sabd': f'({T})({SA} > {SB} ? ({I}){SA} - ({I}){SB} : ({I}){SB} - ({I}){SA})', 'uabd': f'({T})({A} > {B} ? {A} - {B} : {B} - {A})',
              'sqadd': f'({{ {I} t_ = ({I}){SA} + ({I}){SB}; ({T})(t_ > ((({I})1 << {e - 1}) - 1) ? ((({I})1 << {e - 1}) - 1) : (t_ < (-(({I})1 << {e - 1})) ? (-(({I})1 << {e - 1})) : t_)); }})',
              'sqsub': f'({{ {I} t_ = ({I}){SA} - ({I}){SB}; ({T})(t_ > ((({I})1 << {e - 1}) - 1) ? ((({I})1 << {e - 1}) - 1) : (t_ < (-(({I})1 << {e - 1})) ? (-(({I})1 << {e - 1})) : t_)); }})',
              'uqadd': f'({{ unsigned {I} t_ = (unsigned {I}){A} + {B}; ({T})(t_ > ({T})~({T})0 ? ({T})~({T})0 : t_); }})',
              'uqsub': f'({T})({A} > {B} ? {A} - {B} : 0)',
              'sqdmulh': f'({{ {I} t_ = (2 * ({I}){SA} * ({I}){SB}) >> {e}; ({T})(t_ > ((({I})1 << {e - 1}) - 1) ? ((({I})1 << {e - 1}) - 1) : t_); }})',
              'sqrdmulh': f'({{ {I} t_ = (2 * ({I}){SA} * ({I}){SB} + (({I})1 << {e - 1})) >> {e}; ({T})(t_ > ((({I})1 << {e - 1}) - 1) ? ((({I})1 << {e - 1}) - 1) : t_); }})',
              'cmhi': f'({A} > {B}) ? ({T})~({T})0 : 0', 'cmhs': f'({A} >= {B}) ? ({T})~({T})0 : 0'}[op]
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {ex}; v[{d}] = r_; }}'
    if op == 'cls' and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1])
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})(__builtin_clrsbll((long long)v[{s1}].{SFLD[e]}[i]) - {64 - e}); v[{d}] = r_; }}'
    if op in ('saddl', 'saddl2', 'uaddl', 'uaddl2', 'ssubl', 'ssubl2', 'usubl', 'usubl2', 'sabdl', 'sabdl2', 'uabdl', 'uabdl2', 'sqdmull', 'sqdmull2'):
        d, (n, e) = vreg(a[0]); s1, (ns, es) = vreg(a[1]); s2, _ = vreg(a[2]); hi_ = n if op.endswith('2') else 0
        sg = op[0] == 's'; V = SFLD[es] if sg else FLD[es]; ct = 'int64_t' if sg else 'uint64_t'
        A, B = f'({ct})v[{s1}].{V}[i + {hi_}]', f'({ct})v[{s2}].{V}[i + {hi_}]'
        base = op.rstrip('2')
        if base == 'sqdmull':
            mx = (1 << (e - 1)) - 1
            ex = f'({{ __int128 t_ = 2 * (__int128){A} * (__int128){B}; ({UT[e]})(t_ > (__int128){mx}LL ? (__int128){mx}LL : t_); }})'
        elif base.endswith('abdl'):
            ex = f'({UT[e]})({A} > {B} ? {A} - {B} : {B} - {A})'
        else:
            ex = f'({UT[e]})((uint64_t){A} {"+" if base.endswith("addl") else "-"} (uint64_t){B})'
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = {ex}; v[{d}] = r_; }}'
    if op in ('ssubw', 'ssubw2', 'usubw', 'usubw2'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); s2, (n2, e2) = vreg(a[2]); hi_ = n if op.endswith('2') else 0
        w2 = f'v[{s2}].{FLD[e2]}[i + {hi_}]' if op[0] == 'u' else f'(uint64_t)(int64_t)v[{s2}].{SFLD[e2]}[i + {hi_}]'
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})(v[{s1}].{FLD[e]}[i] - {w2}); v[{d}] = r_; }}'
    if op in ('saddlv', 'uaddlv', 'smaxv', 'sminv'):
        mr = re.fullmatch(r'([bhsd])(\d+)', a[0]); r = int(mr[2]); s1, (n, e) = vreg(a[1])
        if op.endswith('addlv'):
            V = SFLD[e] if op[0] == 's' else FLD[e]; ct = 'int64_t' if op[0] == 's' else 'uint64_t'
            return f'{{ {ct} t_ = 0; for (int i = 0; i < {n}; i++) t_ += v[{s1}].{V}[i]; qv r_ = {{0}}; r_.{FLD[2 * e]}[0] = ({UT[2 * e]})t_; v[{r}] = r_; }}'
        rel = '>' if op == 'smaxv' else '<'
        return (f'{{ {ST[e]} t_ = v[{s1}].{SFLD[e]}[0]; for (int i = 1; i < {n}; i++) if (v[{s1}].{SFLD[e]}[i] {rel} t_) t_ = v[{s1}].{SFLD[e]}[i]; '
                f'qv r_ = {{0}}; r_.{FLD[e]}[0] = ({UT[e]})t_; v[{r}] = r_; }}')
    if op in ('uaddlp', 'saddlp', 'uadalp', 'sadalp'):
        d, (n, e) = vreg(a[0]); s1, (ns, es) = vreg(a[1]); sg = op[0] == 's'
        V = SFLD[es] if sg else FLD[es]; ct = 'int64_t' if sg else 'uint64_t'
        acc = f'v[{d}].{FLD[e]}[i] + ' if 'adal' in op else ''
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{FLD[e]}[i] = ({UT[e]})({acc}(uint64_t)(({ct})v[{s1}].{V}[2*i] + ({ct})v[{s1}].{V}[2*i+1])); v[{d}] = r_; }}'
    if op in ('addhn', 'addhn2', 'raddhn', 'raddhn2', 'subhn', 'subhn2', 'rsubhn', 'rsubhn2'):
        d, (n, e) = vreg(a[0]); s1, (ns, es) = vreg(a[1]); s2, _ = vreg(a[2]); two = op.endswith('2'); base = op.rstrip('2')
        sym = '+' if 'add' in base else '-'
        rnd = f' + (1ULL << {e - 1})' if base[0] == 'r' else ''
        keep = f'qv r_ = v[{d}];' if two else 'qv r_ = {0};'
        return (f'{{ {keep} for (int i = 0; i < {ns}; i++) r_.{FLD[e]}[i + {ns if two else 0}] = ({UT[e]})((({UT[es]})((uint64_t)v[{s1}].{FLD[es]}[i] {sym} v[{s2}].{FLD[es]}[i]{rnd})) >> {e}); v[{d}] = r_; }}')
    if op in ('ssra', 'usra', 'srsra', 'ursra'):
        d, (n, e) = vreg(a[0]); s, _ = vreg(a[1]); sh = imm(a[2]); F, SF, T = FLD[e], SFLD[e], UT[e]
        rnd = f' + ((__int128)1 << ({sh} - 1))' if op[1] == 'r' or op[0:2] == 'ur' else ''
        src = f'(__int128)v[{s}].{SF}[i]' if op[0] == 's' else f'(__int128)v[{s}].{F}[i]'
        return f'{{ qv r_ = v[{d}]; for (int i = 0; i < {n}; i++) r_.{F}[i] = ({T})(r_.{F}[i] + ({T})((({src}){rnd}) >> {sh}));{" r_.d[1] = 0;" if n * e == 64 else ""} v[{d}] = r_; }}'
    if op in ('sqshl', 'uqshl', 'sqshlu') and a[0].startswith('v'):
        d, (n, e) = vreg(a[0]); s1, _ = vreg(a[1]); F, SF, T = FLD[e], SFLD[e], UT[e]
        smx, smn = (1 << (e - 1)) - 1, -(1 << (e - 1))
        if a[2].startswith('#'):
            sh = imm(a[2])
            if op == 'sqshl':
                ex = f'({{ __int128 t_ = (__int128)v[{s1}].{SF}[i] << {sh}; ({T})(t_ > (((__int128)1 << {e - 1}) - 1) ? (((__int128)1 << {e - 1}) - 1) : (t_ < (-((__int128)1 << {e - 1})) ? (-((__int128)1 << {e - 1})) : t_)); }})'
            elif op == 'uqshl':
                ex = f'({{ unsigned __int128 t_ = (unsigned __int128)v[{s1}].{F}[i] << {sh}; ({T})(t_ > ({T})~({T})0 ? ({T})~({T})0 : t_); }})'
            else:
                ex = f'({{ __int128 t_ = (__int128)v[{s1}].{SF}[i] << {sh}; ({T})(t_ < 0 ? 0 : (t_ > (__int128)({T})~({T})0 ? (__int128)({T})~({T})0 : t_)); }})'
            return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {ex}; v[{d}] = r_; }}'
        if op != 'sqshl':
            raise Unsupported(f'{op} {args}')
        s2, _ = vreg(a[2]); sv = f'(int)(int8_t)v[{s2}].b[i * {e // 8}]'
        ex = (f'({{ int s_ = {sv}; __int128 x_ = (__int128)v[{s1}].{SF}[i], t_; '
              f'if (s_ >= 0) {{ t_ = s_ >= 64 ? (x_ > 0 ? (__int128)1 << 100 : (x_ < 0 ? -((__int128)1 << 100) : 0)) : x_ << s_; }} else t_ = x_ >> (-s_ >= {e} ? {e - 1} : -s_); '
              f'({T})(t_ > (((__int128)1 << {e - 1}) - 1) ? (((__int128)1 << {e - 1}) - 1) : (t_ < (-((__int128)1 << {e - 1})) ? (-((__int128)1 << {e - 1})) : t_)); }})')
        return f'{{ qv r_ = {{0}}; for (int i = 0; i < {n}; i++) r_.{F}[i] = {ex}; v[{d}] = r_; }}'
    if op in ('sqshrun', 'sqshrun2', 'sqrshrun', 'sqrshrun2', 'uqxtn', 'uqxtn2', 'uqshrn', 'uqshrn2', 'uqrshrn', 'uqrshrn2'):
        d, (n, e) = vreg(a[0]); s, (ns, es) = vreg(a[1]); sh = imm(a[2]) if len(a) > 2 else 0
        two = op.endswith('2'); base = op.rstrip('2'); umax_ = (1 << e) - 1
        rnd = f' + ((__int128)1 << {sh - 1})' if base in ('sqrshrun', 'uqrshrn') else ''
        if base.startswith('sq'):
            w = f'((((__int128)v[{s}].{SFLD[es]}[i]){rnd}) >> {sh})'
            val = f'({UT[e]})(({w}) < 0 ? 0 : (({w}) > {umax_} ? {umax_} : ({w})))'
        else:
            w = f'((((unsigned __int128)v[{s}].{FLD[es]}[i]){rnd.replace("(__int128)", "(unsigned __int128)")}) >> {sh})'
            val = f'({UT[e]})(({w}) > {umax_} ? {umax_} : ({w}))'
        keep = f'qv r_ = v[{d}];' if two else 'qv r_ = {0};'
        return f'{{ {keep} for (int i = 0; i < {ns}; i++) r_.{FLD[e]}[i + {ns if two else 0}] = {val}; v[{d}] = r_; }}'
    raise Unsupported(f'{op} {args}')


STARTS = sorted(a for a, _ in info.values())
BYADDR = {a: n for n, (a, _) in info.items()}
BYNAME = set(info)
# names manual_decls.h maps onto libc with #define: call them like imports (real prototype)
_here = os.path.dirname(os.path.abspath(__file__))
MACROS = set()
for _h in ('manual_decls.h', 'android_decls.h'):   # android_decls.h: flattened C++ projects (snprintf -> rehost_fortify_snprintf, ...)
    if os.path.exists(os.path.join(_here, _h)):
        MACROS |= set(re.findall(r'^#define (\w+)', open(os.path.join(_here, _h)).read(), re.M))
# C++ imports seen through the PLT by their mangled name -> the runtime's name (rec/import_names.py)
sys.path.insert(0, _here)
import import_names
# functions android_decls.h / manual_decls.h already prototype (FourCCToMime, operator_new, ...)
HDR_DECLARED = set()
for _h in ('manual_decls.h', 'android_decls.h'):
    if os.path.exists(os.path.join(_here, _h)):
        HDR_DECLARED |= set(re.findall(r'\b([A-Za-z_]\w*)\s*\(', open(os.path.join(_here, _h)).read()))
IMPORT_ALIAS = import_names.ALIAS if os.path.exists(os.path.join(_here, 'android_decls.h')) else {}
MACROS |= set(IMPORT_ALIAS.values())   # declared by android_decls.h: call through the import path


DEMANGLED = set()


_SELF = None
def self_defined():
    """mangled symbols this library exports itself -> the project's function at that address: calls to
    a default-visibility function of the same library go through the PLT under the mangled name"""
    global _SELF
    if _SELF is None:
        by_addr = {a: n for n, (a, _) in info.items()}
        nm = os.path.join(os.path.dirname(OBJDUMP), 'llvm-nm')
        out = subprocess.run([nm, '-D', '--defined-only', lib], capture_output=True, text=True).stdout
        _SELF = {}
        M = all_insns()['map']
        for l in out.splitlines():
            c = l.split()
            if len(c) == 3 and c[1] in 'Tt' and int(c[0], 16) in by_addr:
                _SELF[c[2]] = by_addr[int(c[0], 16)]
            elif len(c) == 3 and c[1] in 'Tt':
                # an exported one-instruction thunk (`b <import@plt>`, e.g. QuramQmage_Free -> free) is not a
                # function of the export: calls to it are calls to that import
                op_, ar_ = M.get(int(c[0], 16), ('', ''))
                m_ = re.search(r'<([^>@+]+)@plt>', ar_)
                if op_ == 'b' and m_:
                    _SELF[c[2]] = m_[1]
    return _SELF
def import_name(callee):
    """PLT import -> the C name the flattened project uses (rec/import_names.py)"""
    if callee and callee not in BYNAME and callee in self_defined():
        return self_defined()[callee]
    if not IMPORT_ALIAS or not callee:
        return callee
    flat = import_names.flat_name(callee) or callee
    if flat != callee:
        MACROS.add(flat)
        if flat not in HDR_DECLARED:   # e.g. dec_slm: no header declares it, so the lifted TU does
            DEMANGLED.add(flat)
    return flat
CALLEES = set()
IMP_DECL = set()
_DL = {'dlopen', 'dlsym', 'dlclose', 'dlerror'}   # <dlfcn.h> (prelude); package.py may route them to dependency rehosts with -D


def imp_ref(callee):
    """C name through which lifted code calls an import. Names the project headers declare or map with a
    macro are used as they are; any other import (another library's function, zlib, a *_chk entry point no
    host header declares) gets a private declaration bound to the same symbol, so no header has to know it."""
    if callee in MACROS or callee in HDR_DECLARED or callee in _DL or callee in BYNAME:
        return callee
    IMP_DECL.add(callee)
    return f'limp_{callee}'


_ALL = {}


def all_insns():
    """whole-text instruction map + the set of addresses that are real call targets"""
    if not _ALL:
        out = subprocess.run([OBJDUMP, '-d', '--no-show-raw-insn', lib], capture_output=True, text=True).stdout
        m_ = {}
        for l in out.splitlines():
            m = re.match(r'\s+([0-9a-f]+):\s+(\S+)\s*(.*)', l)
            if m:
                m_[int(m[1], 16)] = (m[2], m[3].strip())
        bl = {int(t, 16) for op, ar in m_.values() if op == 'bl' for t in re.findall(r'0x([0-9a-f]+)', ar)[:1]}
        _ALL.update(map=m_, bl=bl)
    return _ALL


def is_island(t):
    """code reached only by plain branches (branch islands, outlined tails Ghidra split off)"""
    A = all_insns()
    if t in A['bl']:
        return False
    M = A['map']
    # a PLT stub (`adrp x16; ldr x17; add x16; br x17`) reached by `b` is a tail call to the import, not an island
    if M.get(t, ('', ''))[0] == 'adrp' and M[t][1].startswith('x16') and any(M.get(t + k, ('', ''))[0] == 'br' for k in (8, 12, 16)):
        return False
    n = BYADDR.get(t)
    return t in M and (n is None or n.startswith('FUN_'))


def frame_need(insns):
    """bytes of private stack: every sp decrement in the function, the 64-byte stack-argument area, slack"""
    n = 0
    for _, op, args in insns:
        m = re.match(r'sp, sp, #(0x[0-9a-f]+|\d+)(, lsl #12)?', args)
        if op == 'sub' and m:
            n += int(m[1], 0) << (12 if m[2] else 0)   # `sub sp, sp, #0x3, lsl #12`: a 12 KiB local buffer
        m = re.search(r'\[sp, #-(0x[0-9a-f]+|\d+)\]!', args)
        if m:
            n += int(m[1], 0)
    return max(1024, ((n + 64 + 512) + 15) & ~15)


def code_address_insns(insns):
    """adr / adrp+add that materialise the address of a function (a callback stored into a table, e.g.
    init_saviff filling the scmn_mfal_* I/O table): QADDR(original address) is the original code in the
    hybrid but only a non-executable data copy on the host, so these become the rebuilt function's
    address (`&name`; in the hybrid that name is the dispatch stub). {insn addr: (dest reg, function)}"""
    out, page = {}, {}
    def fn_at(t):
        """function whose address t is: its entry, or a CFI jump-table slot (`[bti c;] b <function>`) for it,
        which Ghidra does not make a function of"""
        if t in BYADDR:
            return BYADDR[t]
        M = all_insns()['map']
        for k in (t, t + 4):
            op_, ar_ = M.get(k, ('', ''))
            if op_ == 'b':
                m_ = re.match(r'0x([0-9a-f]+)', ar_)
                return BYADDR.get(int(m_[1], 16)) if m_ else None
            if op_ != 'bti':
                return None
        return None
    for addr, op, args in insns:
        a = split_ops(re.sub(r'\s*//.*', '', args)) if not op.startswith('<') else []
        if op == 'adrp' and len(a) == 2:
            page[a[0]] = int(re.match(r'0x([0-9a-f]+)', a[1])[1], 16)
            continue
        if op == 'adr' and len(a) == 2:
            t = int(re.match(r'0x([0-9a-f]+)', a[1])[1], 16)
            if fn_at(t):
                out[addr] = (a[0], fn_at(t))
            continue
        if op == 'add' and len(a) == 3 and a[1] in page and a[2].startswith('#') and a[0].startswith('x'):
            t = page[a[1]] + imm(a[2])
            if fn_at(t):
                out[addr] = (a[0], fn_at(t))
        if a and a[0] in page and op not in ('str', 'stp', 'strb', 'strh', 'cmp', 'tst'):
            page.pop(a[0], None)   # register overwritten: the page no longer applies
    return out


def lift(name):
    lo, size = info[name]
    # hand-written assembly: Ghidra's function size can stop early (code after the last return
    # that is only reached by a backward branch). Lift up to the next known function entry.
    nxt = next((a for a in STARTS if a > lo), lo + size)
    hi = max(lo + size, nxt)
    out = subprocess.run([OBJDUMP, '-d', '--no-show-raw-insn', f'--start-address={lo:#x}', f'--stop-address={hi:#x}', lib],
                         capture_output=True, text=True).stdout
    insns = []
    for l in out.splitlines():
        m = re.match(r'\s+([0-9a-f]+):\s+(\S+)\s*(.*)', l)
        if m:
            insns.append((int(m[1], 16), m[2], m[3].strip()))
    # keep only instructions reachable from the entry (follow branches; stop at returns)
    at = {a: (op, args) for a, op, args in insns}
    A = all_insns()
    reach, work = set(), [lo]
    islands = set()
    while work:
        a = work.pop()
        if a in reach:
            continue
        if a not in at:
            if a in A['map'] and (a in islands or is_island(a)):
                at[a] = A['map'][a]; islands.add(a)
            else:
                continue
        reach.add(a)
        op, args = at[a]
        tg = re.findall(r'0x([0-9a-f]+)', args.split(',')[-1]) if op in ('b', 'cbz', 'cbnz', 'tbz', 'tbnz') or op.startswith('b.') else []
        if tg:
            work.append(int(tg[0], 16))
            if a in islands or (op == 'b' and not lo <= int(tg[0], 16) < hi and is_island(int(tg[0], 16))):
                islands.add(int(tg[0], 16))
        if op == 'b' or op == 'ret' or (op in ('blr', 'br') and args.strip() == 'x30'):
            continue
        if a in islands:
            islands.add(a + 4)
        work.append(a + 4)
    JUMPS[0] = any(op == 'br' and args.strip() != 'x30' for _, op, args in insns if _ in reach)
    if JUMPS[0]:   # jump-table targets are not visible to the walk: keep the whole function range
        reach |= {a_ for a_, op, _ in insns if lo <= a_ < lo + size and not op.startswith('<')}
    keep = {i[0]: i for i in insns if i[0] in reach}
    for a_ in reach:
        if a_ in islands and a_ not in keep:
            keep[a_] = (a_, at[a_][0], at[a_][1])
    insns = [keep[a_] for a_ in sorted(keep)]
    labels, body = set(), []
    fptr = code_address_insns(insns)
    for addr, op, args in insns:
        if op.startswith('<') or op in ('udf', '.word'):   # constant pool / padding between functions
            body.append((addr, op, args, ''))
            continue
        if addr in fptr:
            reg, fname = fptr[addr]
            CALLEES.add(fname)
            body.append((addr, op, args, setx(reg, f'(uint64_t)(void *)&{fname}')))
            continue
        if SCAN is not None:   # LIFT_SCAN=1: list every instruction form the lifter lacks instead of stopping at the first
            try:
                lift_one(op, args, addr, lo, hi, labels)
            except Unsupported as e:
                SCAN.setdefault(re.sub(r'#-?(0x)?[0-9a-f]+', '#N', re.sub(r'\bv\d+', 'v', re.sub(r'\b([xwsdbhq])\d+\b', r'\1', f'{op} {args}'))), []).append(f'{name}@{addr:x}')
            except Exception as e:
                SCAN.setdefault(f'{op} {args}  !! {type(e).__name__}: {e}', []).append(f'{name}@{addr:x}')
            continue
        body.append((addr, op, args, lift_one(op, args, addr, lo, hi, labels)))
    if SCAN is not None:
        return ''
    decl = ['__attribute__((weak)) __thread unsigned char rehost_lift_v[128];   /* v0-v7 across lifted calls: one block per binary */'] + [f'long {c}();' for c in sorted(CALLEES | DEMANGLED) if c != '__stack_chk_fail'] + \
           [f'extern long limp_{c}() __asm__("{c}");' for c in sorted(IMP_DECL)]
    CALLEES.clear(); DEMANGLED.clear(); IMP_DECL.clear()
    lines = [f'/* rehost lift: instruction-level C translation of the AArch64 code ({len(insns)} instructions, rec/lift_neon.py) */'] + decl + [
             f'long {name}(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, long a8, long a9, long a10, long a11, long a12, long a13, long a14, long a15)',
             '{',
             '  typedef union { uint8_t b[16]; int8_t sb[16]; uint16_t h[8]; int16_t sh[8]; uint32_t s[4]; int32_t ss[4]; uint64_t d[2]; int64_t sd[2]; } qv;',
             '  qv v[32]; uint64_t x[31]; int fz = 0, fn = 0, fc = 0, fv = 0;',
             f'  unsigned char stk[{frame_need(insns)}] __attribute__((aligned(16))); uint64_t sp = (uint64_t)(stk + sizeof stk);   /* on the real stack: re-entrant */',
             '  memset(v, 0, sizeof v); memset(x, 0, sizeof x); memcpy(v, rehost_lift_v, 128);',
             '  x[0] = a0; x[1] = a1; x[2] = a2; x[3] = a3; x[4] = a4; x[5] = a5; x[6] = a6; x[7] = a7;',
             '  sp -= 64; { long sa_[8] = {a8, a9, a10, a11, a12, a13, a14, a15}; memcpy((void *)sp, sa_, 64); }   /* stack arguments */',
             '#define SARG(i) (*(long *)(sp + 8 * (i)))',
             '  (void)fn; (void)fc; (void)fv; (void)sp;']
    if JUMPS[0]:
        cases = ' '.join(f'case 0x{a_:x}: goto L_{a_:x};' for a_, _, _, c_ in body if c_ is not None)
        body = [(a_, o_, r_, c_.replace('JUMP_DISPATCH', f'switch (t_) {{ {cases} default: break; }}') if c_ else c_) for a_, o_, r_, c_ in body]
        labels |= {a_ for a_, _, _, _ in body}
    # SIMD/FP argument and result registers (v0-v7) across calls: every lifted function has its own register
    # file, so they travel through one thread-local block (rehost_lift_v, a weak definition in every lifted TU). Without it a lifted
    # callee saw zeros for float/double/vector arguments and its caller never saw a float result.
    def vregs_abi(c):
        if not c:
            return c
        ST_, LD_ = 'memcpy(rehost_lift_v, v, 128);', 'memcpy(v, rehost_lift_v, 128);'
        if c.startswith('return (long)x[0];'):
            return '{ ' + ST_ + ' return (long)x[0]; }'
        if '(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], SARG(0)' in c:
            if 'return ' in c:      # tail call (also inside an if / the computed-jump fallback): the callee publishes its own
                return '{ ' + ST_ + ' ' + c + ' }'
            return '{ ' + ST_ + ' ' + c + ' ' + LD_ + ' }'
        return c
    body = [(a_, o_, r_, vregs_abi(c_)) for a_, o_, r_, c_ in body]
    for addr, op, args, c in body:
        lab = f'L_{addr:x}: ' if addr in labels else ''
        if os.environ.get('LIFT_TRACE') and c and not c.startswith(('if (', 'return')):
            c += f' lift_trace(0x{addr:x}, v, x);'
        lines.append(f'  {lab}{c:<120} /* {addr:x}: {op} {args} */' if c or lab else f'  /* {addr:x}: {op} {args} */')
    lines.append('  memcpy(rehost_lift_v, v, 128); return (long)x[0];')
    lines.append('#undef SARG')
    lines.append('}')
    return '\n'.join(lines) + '\n'


SCAN = {} if os.environ.get('LIFT_SCAN') else None
if SCAN is not None:
    for n in names:
        lift(n)
    for form, where in sorted(SCAN.items(), key=lambda kv: -len(kv[1])):
        print(f'{len(where):5d}  {form}    e.g. {where[0]}')
    sys.exit(0)
for n in names:
    try:
        src = lift(n)
    except Unsupported as e:
        print(f'{n}: NOT LIFTED ({e}) at {LAST[0]}')
        continue
    open(os.environ.get('LIFT_OUT') or os.path.join(OVR, n + '.c'), 'w').write(src)
    print(f'{n}: lifted -> rec/override/{n}.c')
