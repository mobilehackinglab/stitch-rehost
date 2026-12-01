"""C++ imports of a flattened Android library, by mangled name -> the C name the Android runtime
(android/android_rt.c, android_decls.h) gives them. Shared by gen.py (GOT / pointer-table slots,
fixups_ext.c) and lift_neon.py (calls through the PLT)."""
import re

ALIAS = {
    '_Znwm': 'operator_new', '_ZnwmRKSt9nothrow_t': 'operator_new', '_Znam': 'operator_new__',
    '_ZnamRKSt9nothrow_t': 'operator_new__', '_ZdlPv': 'operator_delete', '_ZdlPvm': 'operator_delete',
    '_ZdaPv': 'operator_delete__', '_ZdaPvm': 'operator_delete__',
    '_ZNSt3__119__shared_weak_count14__release_weakEv': '__release_weak',
    '_ZNSt3__119__shared_weak_countD2Ev': 'dtor___shared_weak_count',
    '_ZNKSt3__119__shared_weak_count13__get_deleterERKSt9type_info': '__get_deleter',
    '_ZSt7nothrow': 'rehost_std_nothrow',
    '_ZNSt3__122__libcpp_verbose_abortEPKcz': '__libcpp_verbose_abort',
    '_ZN7android9CallStack18getCurrentInternalEi': 'getCurrentInternal',
    '_ZN7android9CallStack16logStackInternalEPKcPKS0_19android_LogPriority': 'logStackInternal',
    '_ZN7android9CallStack11deleteStackEPS0_': 'deleteStack',
    '_ZN7android4base15GetBoolPropertyERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEb':
        'GetBoolProperty',
}


def flat_name(sym):
    """mangled import -> runtime C name; android::<free function> -> its plain name (as ApplyLibcSigs
    names it: FourCCToMime, dec_slm); None if it is a C++ name the runtime does not provide"""
    if sym in ALIAS:
        return ALIAS[sym]
    m = re.match(r'_ZN7android(\d+)', sym)
    if m:
        n = int(m[1]); name = sym[m.end():m.end() + n]
        if sym[m.end() + n:m.end() + n + 1] == 'E':
            return name
    return None if sym.startswith('_Z') else sym
