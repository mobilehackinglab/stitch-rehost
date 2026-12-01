/* libgcc/compiler-rt outline atomic (LSE helper): exchange, returns the old value */
unsigned short __aarch64_swp2_relax(unsigned short v, unsigned short *ptr)
{
    return __atomic_exchange_n(ptr, v, __ATOMIC_RELAXED);
}
