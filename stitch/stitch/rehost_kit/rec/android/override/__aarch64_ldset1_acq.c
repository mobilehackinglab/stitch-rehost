/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-or, returns the old value */
unsigned char __aarch64_ldset1_acq(unsigned char v, unsigned char *ptr)
{
    return __atomic_fetch_or(ptr, v, __ATOMIC_ACQUIRE);
}
