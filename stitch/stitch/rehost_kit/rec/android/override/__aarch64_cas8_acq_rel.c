/* libgcc/compiler-rt outline atomic (LSE helper): compare-and-swap, returns the old value */
long __aarch64_cas8_acq_rel(long expected, long desired, long *ptr)
{
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return expected;
}
