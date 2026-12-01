/* libgcc/compiler-rt outline atomic (LSE helper): exchange, returns the old value */
unsigned char __aarch64_swp1_acq(unsigned char v, unsigned char *ptr)
{
    return __atomic_exchange_n(ptr, v, __ATOMIC_ACQUIRE);
}
