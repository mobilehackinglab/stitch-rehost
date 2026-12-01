/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-add, returns the old value */
long __aarch64_ldadd8_acq_rel(long v, long *ptr)
{
    return __atomic_fetch_add(ptr, v, __ATOMIC_ACQ_REL);
}
