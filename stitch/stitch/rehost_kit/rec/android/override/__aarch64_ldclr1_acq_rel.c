/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-clear (AND NOT), returns the old value */
unsigned char __aarch64_ldclr1_acq_rel(unsigned char v, unsigned char *ptr)
{
    return __atomic_fetch_and(ptr, ~v, __ATOMIC_ACQ_REL);
}
