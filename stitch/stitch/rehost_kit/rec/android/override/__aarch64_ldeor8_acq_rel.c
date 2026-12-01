/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-xor, returns the old value */
long __aarch64_ldeor8_acq_rel(long v, long *ptr)
{
    return __atomic_fetch_xor(ptr, v, __ATOMIC_ACQ_REL);
}
