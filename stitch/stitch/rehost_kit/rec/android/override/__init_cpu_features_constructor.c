/* rehost: kit override. compiler-rt's AArch64 feature probe (run from .init_array) fills
 * __aarch64_cpu_features from HWCAP for function multi-versioning and the outline-atomics
 * dispatch. On the host the __aarch64_* atomics are this kit's C overrides and nothing else reads
 * the feature word, so there is nothing to probe. (An LLM port of the NEON-heavy original once
 * read constant tables at addresses outside the image.) */
void __init_cpu_features_constructor(unsigned long hwcap, const void *arg)
{
    (void)hwcap; (void)arg;
}
