/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-add, returns the old value */
unsigned char __aarch64_ldadd1_acq(unsigned char v, unsigned char *ptr)
{
    return __atomic_fetch_add(ptr, v, __ATOMIC_ACQUIRE);
}
