/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-xor, returns the old value */
int __aarch64_ldeor4_relax(int v, int *ptr)
{
    return __atomic_fetch_xor(ptr, v, __ATOMIC_RELAXED);
}
