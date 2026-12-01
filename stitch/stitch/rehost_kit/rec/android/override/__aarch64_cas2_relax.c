/* libgcc/compiler-rt outline atomic (LSE helper): compare-and-swap, returns the old value */
unsigned short __aarch64_cas2_relax(unsigned short expected, unsigned short desired, unsigned short *ptr)
{
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    return expected;
}
