/* libgcc/compiler-rt outline atomic (LSE helper): compare-and-swap, returns the old value */
unsigned char __aarch64_cas1_acq_rel(unsigned char expected, unsigned char desired, unsigned char *ptr)
{
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return expected;
}
