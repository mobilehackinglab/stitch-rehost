/* Hybrid (arm64, inside the process running the ORIGINAL library): the names gen.py's Android runtime
 * gives libc++ / bionic entry points (android_decls.h), bound to the real ones, so an object the
 * rehosted code allocates can be freed by original code and vice versa. Hidden: never interposes. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#define H __attribute__((visibility("hidden")))

void *_Znwm(unsigned long);
void *_Znam(unsigned long);
void _ZdlPv(void *);
void _ZdaPv(void *);
int __cxa_guard_acquire(void *);
void __cxa_guard_release(void *);
int __cxa_atexit(void (*)(void *), void *, void *);
void __cxa_finalize(void *);
extern void *__dso_handle;

H void *operator_new(unsigned long n, ...) { return _Znwm(n); }
H void *operator_new__(unsigned long n, ...) { return _Znam(n); }
H void operator_delete(void *p, ...) { _ZdlPv(p); }
H void operator_delete__(void *p, ...) { _ZdaPv(p); }
H int rehost_cxa_guard_acquire(void *g) { return __cxa_guard_acquire(g); }
H void rehost_cxa_guard_release(void *g) { __cxa_guard_release(g); }
/* a swapped-in function registering a static destructor: register it against the hybrid's own DSO */
H int rehost_cxa_atexit(void *fn, void *arg, void *dso) { (void)dso; return __cxa_atexit((void (*)(void *))fn, arg, &__dso_handle); }
H void rehost_cxa_finalize(void *dso) { (void)dso; }
H void rehost_cxa_pure_virtual(void) { fprintf(stderr, "pure virtual method called\n"); abort(); }
H void rehost_libcpp_verbose_abort(const char *fmt, ...) { fprintf(stderr, "libc++: %s\n", fmt); abort(); }
H int rehost_fortify_snprintf(char *d, size_t bos, size_t n, const char *fmt, ...)
{
    if (n > bos) { fprintf(stderr, "FORTIFY: snprintf: prevented write past end of buffer\n"); abort(); }
    va_list ap; va_start(ap, fmt); int r = vsnprintf(d, n, fmt, ap); va_end(ap); return r;
}
/* libc++ std::__shared_weak_count members, as android_rt.c names them */
void _ZNSt3__119__shared_weak_count14__release_weakEv(void *);
void _ZNSt3__119__shared_weak_countD2Ev(void *);
void *_ZNKSt3__119__shared_weak_count13__get_deleterERKSt9type_info(void *, void *);
H void __release_weak(void *self) { _ZNSt3__119__shared_weak_count14__release_weakEv(self); }
H void dtor___shared_weak_count(void *self) { _ZNSt3__119__shared_weak_countD2Ev(self); }
H void *__get_deleter(void *self, void *ti) { return _ZNKSt3__119__shared_weak_count13__get_deleterERKSt9type_info(self, ti); }
/* Samsung extractor helper libraries (libsextractorcmn, libsextractorvc1utils): android:: free functions
 * the rehosted code calls by their plain names. Weak: absent for libraries that do not import them. */
__attribute__((weak)) const char *_ZN7android12FourCCToMimeEj(unsigned int);
__attribute__((weak)) int _ZN7android7dec_slmEP12SVC1_SL_METAPhiii(void *, unsigned char *, int, int, int);
__attribute__((weak)) int _ZN7android10enc_slm_bsEPhP12SVC1_SL_META(unsigned char *, void *);
H const char *FourCCToMime(unsigned int f) { return _ZN7android12FourCCToMimeEj(f); }
H int dec_slm(void *m, unsigned char *b, int a, int c, int n) { return _ZN7android7dec_slmEP12SVC1_SL_METAPhiii(m, b, a, c, n); }
H int enc_slm_bs(unsigned char *b, void *m) { return _ZN7android10enc_slm_bsEPhP12SVC1_SL_META(b, m); }
/* libbase android::base::GetBoolProperty(const std::string &key, bool default): the rehosted code passes
 * the same std::string object the original builds, so forward it unchanged */
__attribute__((weak)) _Bool _ZN7android4base15GetBoolPropertyERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEb(const void *, _Bool);
H _Bool GetBoolProperty(const void *key, _Bool dflt) {
    return _ZN7android4base15GetBoolPropertyERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEb
        ? _ZN7android4base15GetBoolPropertyERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEb(key, dflt) : dflt;
}
/* libutils CallStack (RefBase debugging): never collected */
H void *getCurrentInternal(void) { return NULL; }
H void logStackInternal(void) {}
H void deleteStack(void) {}
