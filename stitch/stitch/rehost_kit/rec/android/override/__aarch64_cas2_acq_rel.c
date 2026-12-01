/* libgcc/compiler-rt outline atomic (LSE helper): compare-and-swap, returns the old value */
unsigned short __aarch64_cas2_acq_rel(unsigned short expected, unsigned short desired, unsigned short *ptr)
{
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return expected;
}
