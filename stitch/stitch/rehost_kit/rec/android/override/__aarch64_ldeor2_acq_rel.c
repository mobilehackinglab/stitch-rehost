/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-xor, returns the old value */
unsigned short __aarch64_ldeor2_acq_rel(unsigned short v, unsigned short *ptr)
{
    return __atomic_fetch_xor(ptr, v, __ATOMIC_ACQ_REL);
}
