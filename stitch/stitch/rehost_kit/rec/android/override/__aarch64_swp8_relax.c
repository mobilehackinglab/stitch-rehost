/* libgcc/compiler-rt outline atomic (LSE helper): exchange, returns the old value */
long __aarch64_swp8_relax(long v, long *ptr)
{
    return __atomic_exchange_n(ptr, v, __ATOMIC_RELAXED);
}
