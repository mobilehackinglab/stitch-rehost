/* Android C++ system libraries (media extractors, codecs, engines) rehosted as C: what Ghidra's
 * output of a clang/AArch64/bionic C++ library assumes beyond ghidra_prelude.h.
 * Included by every generated TU through manual_decls.h (stitch rehost init, flatten_cxx). */
#ifndef REHOST_ANDROID_DECLS_H
#define REHOST_ANDROID_DECLS_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>

#define __thiscall
/* 64-bit carry / overflow flags, as Ghidra emits them for adds/subs with UBSan checks */
#define CARRY8(a, b) ((uint64_t)(a) + (uint64_t)(b) < (uint64_t)(a))
static inline int SCARRY8(int64_t a, int64_t b) { int64_t r; return __builtin_add_overflow(a, b, &r); }
static inline int SBORROW8(int64_t a, int64_t b) { int64_t r; return __builtin_sub_overflow(a, b, &r); }
#define SEXT816(v) ((__int128)(int64_t)(v))
#define SEXT48(v) ((int64_t)(int32_t)(v))
#define ZEXT416(v) ((__uint128_t)(uint32_t)(v))
#define SUB161(v, o) ((uint8_t)((__uint128_t)(v) >> ((o) * 8)))
/* barriers and exclusive-monitor pseudo-ops (only left in code we do not port: atomics are overrides) */
#define DataMemoryBarrier(...) __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define DataSynchronizationBarrier(...) __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define InstructionSynchronizationBarrier(...) ((void)0)
#define LORelease(...) ((void)0)
/* brk #imm = clang's UBSan / CFI / __builtin_trap: the original dies on SIGTRAP there */
#define SoftwareBreakpoint(...) (__builtin_trap(), (void *)0)

/* the C++ ABI helpers the library imports from libc++: renamed so they never interpose on the
 * host's own (the fuzzer is C++ too), implemented in android_rt.c */
#define __cxa_guard_acquire rehost_cxa_guard_acquire
#define __cxa_guard_release rehost_cxa_guard_release
#define __cxa_atexit rehost_cxa_atexit
#define __cxa_finalize rehost_cxa_finalize
#define __cxa_pure_virtual rehost_cxa_pure_virtual
#define __libcpp_verbose_abort rehost_libcpp_verbose_abort
int __cxa_guard_acquire(void *g);
void __cxa_guard_release(void *g);
int __cxa_atexit(void *fn, void *arg, void *dso);
void __cxa_finalize(void *dso);
void __cxa_pure_virtual(void);
void __libcpp_verbose_abort(const char *fmt, ...);
void *operator_new(size_t n, ...);      /* new (std::nothrow) passes the tag too */
void *operator_new__(size_t n, ...);
void operator_delete(void *p, ...);      /* sized delete passes the size too */
void operator_delete__(void *p, ...);

/* libandroidicu (ICU C API with an _android suffix), forwarded to host ICU by android_icu.c */
void *ucnv_open_android(const char *name, int *err);
void ucnv_close_android(void *cnv);
void ucnv_convertEx_android(void *tcnv, void *scnv, char **t, const char *tlim, const char **s, const char *slim,
                            void *pstart, void *psrc, void *ptgt, const void *plim, char reset, char flush, int *err);
void *ucsdet_open_android(int *err);
void ucsdet_close_android(void *d);
void ucsdet_setText_android(void *d, const char *text, int len, int *err);
const void **ucsdet_detectAll_android(void *d, int *found, int *err);
const void *ucsdet_detect_android(void *d, int *err);
const char *ucsdet_getName_android(const void *m, int *err);
int ucsdet_getConfidence_android(const void *m, int *err);

/* libc++ std::__shared_weak_count (shared_ptr/weak_ptr control block) imported from libc++.so:
 * Ghidra prints Base::~Base(this) as `~Base(this)`; gen.py turns that into dtor_Base(this) */
void dtor___shared_weak_count(void *self);
void __release_weak(void *self);
void *__get_deleter(void *self, const void *type_info);

/* clang FORTIFY overload compiled into the library: snprintf(dst, pass_object_size(dst), n, fmt, ...) */
#define snprintf rehost_fortify_snprintf
int snprintf(char *d, size_t bos, size_t n, const char *fmt, ...);

/* libmediandk */
void *AMediaFormat_new(void);
int AMediaFormat_delete(void *f);
int AMediaFormat_clear(void *f);
int AMediaFormat_copy(void *to, void *from);
bool AMediaFormat_getInt32(void *f, const char *k, int32_t *v);
bool AMediaFormat_getInt64(void *f, const char *k, int64_t *v);
bool AMediaFormat_getString(void *f, const char *k, const char **v);
bool AMediaFormat_getBuffer(void *f, const char *k, void **d, size_t *n);
void AMediaFormat_setInt32(void *f, const char *k, int32_t v);
void AMediaFormat_setInt64(void *f, const char *k, int64_t v);
void AMediaFormat_setString(void *f, const char *k, const char *v);
void AMediaFormat_setBuffer(void *f, const char *k, const void *d, size_t n);
/* libbinder_ndk / libbase / libcutils / liblog / bionic */
int AIBinder_getCallingUid(void);
bool GetBoolProperty(void *key, bool dflt);
int __system_property_get(const char *k, char *v);
__attribute__((noreturn)) void __android_log_assert(const char *cond, const char *tag, const char *fmt, ...);
void android_set_abort_message(const char *m);
void __cfi_slowpath(uint64_t id, void *p);
size_t __strlen_chk(const char *s, size_t n);
char *__strncpy_chk2(char *d, const char *s, size_t n, size_t dn, size_t sn);
char *__strcpy_chk(char *d, const char *s, size_t dn);
char *__strcat_chk(char *d, const char *s, size_t dn);
void *__memcpy_chk(void *d, const void *s, size_t n, size_t dn);
int __vsnprintf_chk(char *d, size_t n, int flags, size_t dn, const char *fmt, va_list ap);
unsigned long getauxval(unsigned long t);
/* libsextractorcmn (Samsung): ported from device ground truth (table_port.py) */
const char *FourCCToMime(uint32_t fourcc);
/* libutils CallStack (RefBase debugging only) */
void *getCurrentInternal();
void logStackInternal();
void deleteStack();
#endif
