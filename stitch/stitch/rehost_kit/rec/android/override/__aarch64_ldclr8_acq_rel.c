/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-clear (AND NOT), returns the old value */
long __aarch64_ldclr8_acq_rel(long v, long *ptr)
{
    return __atomic_fetch_and(ptr, ~v, __ATOMIC_ACQ_REL);
}
