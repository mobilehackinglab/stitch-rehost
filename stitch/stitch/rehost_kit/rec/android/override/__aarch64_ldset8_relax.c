/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-or, returns the old value */
long __aarch64_ldset8_relax(long v, long *ptr)
{
    return __atomic_fetch_or(ptr, v, __ATOMIC_RELAXED);
}
