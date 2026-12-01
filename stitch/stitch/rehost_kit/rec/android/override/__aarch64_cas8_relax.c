/* libgcc/compiler-rt outline atomic (LSE helper): compare-and-swap, returns the old value */
long __aarch64_cas8_relax(long expected, long desired, long *ptr)
{
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    return expected;
}
