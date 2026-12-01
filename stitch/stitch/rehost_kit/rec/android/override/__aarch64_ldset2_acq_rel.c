/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-or, returns the old value */
unsigned short __aarch64_ldset2_acq_rel(unsigned short v, unsigned short *ptr)
{
    return __atomic_fetch_or(ptr, v, __ATOMIC_ACQ_REL);
}
