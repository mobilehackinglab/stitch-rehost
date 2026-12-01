/* Host-side runtime for the rehosted Quram JPEG decoder: what bionic / the rest of
 * libimagecodec.quram.so provided to the recompiled functions. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

long quram_fake_tls[16];   /* bionic keeps the stack guard at tpidr_el0+0x28 */

int __android_log_print(int prio, const char *tag, const char *fmt, ...)
{
    (void)prio;
    if (getenv("QURAM_LOG")) {
        va_list ap;
        va_start(ap, fmt);
        fprintf(stderr, "[%s] ", tag);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
    }
    return 0;
}

void __stack_chk_fail_quram(void)
{
    fprintf(stderr, "quram: stack guard mismatch\n");
    abort();
}

#if defined(__aarch64__)
int __vsprintf_chk(char *s, int flag, size_t slen, const char *fmt, va_list ap)
{
    (void)flag; (void)slen;
    return vsprintf(s, fmt, ap);
}
#else
/* Lifted callers (rec/lift_neon.py) pass what the machine code built: a pointer to an AArch64
 * va_list {stack, gr_top, vr_top, gr_offs, vr_offs}. Walk it by the AAPCS64 rules and format
 * one conversion at a time (integer, pointer and string conversions: all the library uses). */
struct a64_va { char *stack, *gr_top, *vr_top; int gr_offs, vr_offs; };
static long a64_next(struct a64_va *v)
{
    long r;
    if (v->gr_offs < 0) { r = *(long *)(v->gr_top + v->gr_offs); v->gr_offs += 8; }
    else { r = *(long *)v->stack; v->stack += 8; }
    return r;
}
int __vsprintf_chk(char *s, int flag, size_t slen, const char *fmt, void *ap)
{
    (void)flag; (void)slen;
    struct a64_va v = *(struct a64_va *)ap;
    char *o = s, spec[32];
    for (const char *p = fmt; *p; ) {
        if (*p != '%') { *o++ = *p++; continue; }
        if (p[1] == '%') { *o++ = '%'; p += 2; continue; }
        const char *q = p + 1;
        while (*q && !strchr("diouxXcsp", *q)) q++;
        size_t n = (size_t)(q - p + 1) < sizeof spec ? (size_t)(q - p + 1) : sizeof spec - 1;
        memcpy(spec, p, n); spec[n] = 0;
        long a = a64_next(&v);
        int l = strchr(spec, 'l') != 0;
        o += *q == 's' || *q == 'p' ? sprintf(o, spec, (void *)a)
           : l ? sprintf(o, spec, a) : sprintf(o, spec, (int)a);
        p = *q ? q + 1 : q;
    }
    *o = 0;
    return (int)(o - s);
}
#endif

/* A pointer table slot or stub for code that was not rehosted was reached: the input left the rebuilt
 * path. Abort with a message (triage recognises "reached non-rehosted code" as a rebuild limit, not a
 * bug). It must not _exit(): in an in-process fuzzer that silently ends the whole campaign. */
void quram_missing_function(unsigned long vaddr)
{
    fprintf(stderr, "quram: reached non-rehosted code at 0x%lx\n", vaddr);
    abort();
}

/* Outside the JPEG path (cut from the closure): report failure the way the originals do. */
long QDngParseMetaData() { return 0; }
long QDngParseMetaDataBA() { return 0; }
int getTIFFImageInfo() { return 0; }
long QURAMWINKI_DecodeBMP() { return 0; }
long QURAMWINKI_DecodeGIF() { return 0; }
long QURAMWINKI_DecodeWBMP() { return 0; }
long decodeQPNG() { return 0; }
long decodeTIFF() { return 0; }
void TransformICC() {}
long qpng_read_fn() { return 0; }

/* bionic entry points the host libc lacks. Weak: a project runtime may provide its own. */
#include <unistd.h>
__attribute__((weak)) ssize_t __write_chk(int fd, const void *buf, size_t n, size_t bn)
{
    if (n > bn) { fprintf(stderr, "FORTIFY: write: prevented read past end of buffer\n"); abort(); }
    return write(fd, buf, n);
}
/* bionic's errno accessor */
#include <errno.h>
__attribute__((weak)) int *__errno(void) { return &errno; }
/* bionic's pthread_cleanup_push/pop are real functions over a caller-owned record (glibc: macros) */
struct rehost_cleanup { struct rehost_cleanup *prev; void (*fn)(void *); void *arg; };
__attribute__((weak)) void __pthread_cleanup_push(struct rehost_cleanup *c, void (*fn)(void *), void *arg) { c->prev = 0; c->fn = fn; c->arg = arg; }
__attribute__((weak)) void __pthread_cleanup_pop(struct rehost_cleanup *c, int execute) { if (execute && c->fn) c->fn(c->arg); }
