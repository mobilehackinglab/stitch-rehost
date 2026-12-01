/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-clear (AND NOT), returns the old value */
int __aarch64_ldclr4_acq_rel(int v, int *ptr)
{
    return __atomic_fetch_and(ptr, ~v, __ATOMIC_ACQ_REL);
}
