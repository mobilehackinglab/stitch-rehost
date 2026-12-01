/* libgcc/compiler-rt outline atomic (LSE helper): fetch-and-add, returns the old value */
int __aarch64_ldadd4_relax(int v, int *ptr)
{
    return __atomic_fetch_add(ptr, v, __ATOMIC_RELAXED);
}
