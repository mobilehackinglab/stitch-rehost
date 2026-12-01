/* libgcc/compiler-rt outline atomic (LSE helper): compare-and-swap, returns the old value */
int __aarch64_cas4_relax(int expected, int desired, int *ptr)
{
    __atomic_compare_exchange_n(ptr, &expected, desired, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    return expected;
}
