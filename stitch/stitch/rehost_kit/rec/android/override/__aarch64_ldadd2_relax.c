/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-add, returns the old value */
unsigned short __aarch64_ldadd2_relax(unsigned short v, unsigned short *ptr)
{
    return __atomic_fetch_add(ptr, v, __ATOMIC_RELAXED);
}
