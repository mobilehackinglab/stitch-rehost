/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-xor, returns the old value */
unsigned char __aarch64_ldeor1_acq_rel(unsigned char v, unsigned char *ptr)
{
    return __atomic_fetch_xor(ptr, v, __ATOMIC_ACQ_REL);
}
