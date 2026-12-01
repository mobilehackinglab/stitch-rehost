/* libgcc/compiler-rt outline atomic (LSE helper): exchange, returns the old value */
int __aarch64_swp4_acq_rel(int v, int *ptr)
{
    return __atomic_exchange_n(ptr, v, __ATOMIC_ACQ_REL);
}
