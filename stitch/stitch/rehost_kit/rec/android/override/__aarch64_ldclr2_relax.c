/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-clear (AND NOT), returns the old value */
unsigned short __aarch64_ldclr2_relax(unsigned short v, unsigned short *ptr)
{
    return __atomic_fetch_and(ptr, ~v, __ATOMIC_RELAXED);
}
