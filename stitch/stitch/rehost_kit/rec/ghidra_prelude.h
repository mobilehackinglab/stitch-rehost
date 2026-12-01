/* Types and helpers that Ghidra's decompiler output assumes (LP64, little-endian). */
#ifndef GHIDRA_PRELUDE_H
#define GHIDRA_PRELUDE_H
#include <stdint.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/stat.h>

typedef unsigned char undefined;
typedef unsigned char undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined4;
typedef uint64_t undefined8;
typedef unsigned char byte;
typedef unsigned char uchar;
typedef unsigned short ushort;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef long long longlong;
typedef unsigned long long ulonglong;
typedef unsigned char undefined3[3];
typedef unsigned char undefined5[5];
typedef unsigned char undefined6[6];
typedef unsigned char undefined7[7];
typedef __uint128_t undefined16;
typedef unsigned char quram_v128 __attribute__((vector_size(16)));  /* a q register: passed in xmm on x86-64 */
typedef long code();                   /* unprototyped: called as (*(code *)p)(...) */
typedef int16_t short16;
typedef uint32_t uint3;      /* 3-byte values Ghidra could not size: widened */
typedef uint64_t uint6;
typedef uint64_t uint5;
typedef uint64_t uint7;
typedef struct { unsigned char b[9]; } unkbyte9;
typedef struct { unsigned char b[10]; } unkbyte10;
typedef unsigned char uchar16[16];

/* CONCATxy(hi, lo): x-byte hi, y-byte lo -> (x+y)-byte value */
#define CONCAT11(h, l) ((uint16_t)(((uint16_t)(uint8_t)(h) << 8) | (uint8_t)(l)))
#define CONCAT12(h, l) ((uint32_t)(((uint32_t)(uint8_t)(h) << 16) | (uint16_t)(l)))
#define CONCAT13(h, l) ((uint32_t)(((uint32_t)(uint8_t)(h) << 24) | ((uint32_t)(l) & 0xffffff)))
#define CONCAT14(h, l) ((uint64_t)(((uint64_t)(uint8_t)(h) << 32) | (uint32_t)(l)))
#define CONCAT15(h, l) ((uint64_t)(((uint64_t)(uint8_t)(h) << 40) | ((uint64_t)(l) & 0xffffffffffULL)))
#define CONCAT16(h, l) ((uint64_t)(((uint64_t)(uint8_t)(h) << 48) | ((uint64_t)(l) & 0xffffffffffffULL)))
#define CONCAT17(h, l) ((uint64_t)(((uint64_t)(uint8_t)(h) << 56) | ((uint64_t)(l) & 0xffffffffffffffULL)))
#define CONCAT21(h, l) ((uint32_t)(((uint32_t)(uint16_t)(h) << 8) | (uint8_t)(l)))
#define CONCAT22(h, l) ((uint32_t)(((uint32_t)(uint16_t)(h) << 16) | (uint16_t)(l)))
#define CONCAT24(h, l) ((uint64_t)(((uint64_t)(uint16_t)(h) << 32) | (uint32_t)(l)))
#define CONCAT26(h, l) ((uint64_t)(((uint64_t)(uint16_t)(h) << 48) | ((uint64_t)(l) & 0xffffffffffffULL)))
#define CONCAT31(h, l) ((uint32_t)(((uint32_t)(h) << 8) | (uint8_t)(l)))
#define CONCAT32(h, l) ((uint64_t)(((uint64_t)((uint32_t)(h) & 0xffffff) << 16) | (uint16_t)(l)))
#define CONCAT35(h, l) ((uint64_t)(((uint64_t)((uint32_t)(h) & 0xffffff) << 40) | ((uint64_t)(l) & 0xffffffffffULL)))
#define CONCAT44(h, l) ((uint64_t)(((uint64_t)(uint32_t)(h) << 32) | (uint32_t)(l)))
#define CONCAT62(h, l) ((uint64_t)(((uint64_t)(h) << 16) | (uint16_t)(l)))
#define CONCAT71(h, l) ((uint64_t)(((uint64_t)(h) << 8) | (uint8_t)(l)))
#define CONCAT88(h, l) ((((__uint128_t)(uint64_t)(h)) << 64) | (uint64_t)(l))

/* SUBxy(v, off): y-byte slice of x-byte v starting at byte off */
#define SUB41(v, o) ((uint8_t)((uint32_t)(v) >> ((o) * 8)))
#define SUB42(v, o) ((uint16_t)((uint32_t)(v) >> ((o) * 8)))
#define SUB81(v, o) ((uint8_t)((uint64_t)(v) >> ((o) * 8)))
#define SUB82(v, o) ((uint16_t)((uint64_t)(v) >> ((o) * 8)))
#define SUB84(v, o) ((uint32_t)((uint64_t)(v) >> ((o) * 8)))
#define SUB168(v, o) ((uint64_t)((__uint128_t)(v) >> ((o) * 8)))
#define SUB164(v, o) ((uint32_t)((__uint128_t)(v) >> ((o) * 8)))
#define ZEXT48(v) ((uint64_t)(uint32_t)(v))
#define ZEXT816(v) ((__uint128_t)(uint64_t)(v))
#define SEXT48(v) ((int64_t)(int32_t)(v))
#define LZCOUNT(v) ((v) == 0 ? (int)(8 * sizeof(v)) : __builtin_clzll((uint64_t)(v)) - (int)(64 - 8 * sizeof(v)))
/* carry / overflow flags of 32-bit add/sub, as Ghidra emits them */
#define CARRY4(a, b) ((uint32_t)(a) + (uint32_t)(b) < (uint32_t)(a))
static inline int SCARRY4(int32_t a, int32_t b) { int32_t r; return __builtin_add_overflow(a, b, &r); }
static inline int SBORROW4(int32_t a, int32_t b) { int32_t r; return __builtin_sub_overflow(a, b, &r); }
#define POPCOUNT(v) __builtin_popcountll((uint64_t)(v))

/* AArch64 `fmov d0, x0` / `fmov s0, w0` move BITS between register files; Ghidra prints them as
 * the C casts (double)x / (float)x, which CONVERT. gen.py rewrites those casts to these macros
 * where the machine code has the fmov: integer operands are reinterpreted, float operands keep
 * the numeric conversion. */
static inline double rehost_bits_f64(uint64_t v) { double d; memcpy(&d, &v, 8); return d; }
static inline float rehost_bits_f32(uint32_t v) { float f; memcpy(&f, &v, 4); return f; }
#define REHOST_F64(x) _Generic((x), double: (double)(x), float: (double)(x), long double: (double)(x), \
                               default: rehost_bits_f64((uint64_t)(x)))
#define REHOST_F32(x) _Generic((x), double: (float)(x), float: (float)(x), long double: (float)(x), \
                               default: rehost_bits_f32((uint32_t)(x)))

/* arm64 thread pointer: only used for the bionic stack-guard slot at +0x28 */
#ifdef QURAM_HYBRID
#define tpidr_el0 ((long)__builtin_thread_pointer())
#else
extern long quram_fake_tls[16];
#define tpidr_el0 ((long)quram_fake_tls)
#endif

/* data image of the original library (see image.c): ghidra address -> host pointer */
#define QIMG_BASE 0x100000UL
#ifdef QURAM_HYBRID   /* swap-in verification: data lives in the ORIGINAL library's live mapping */
extern unsigned char *quram_orig_base;
#define QADDR(a) ((void *)(quram_orig_base + ((unsigned long)(a) - QIMG_BASE)))
#else
extern unsigned char quram_image[];
#define QADDR(a) ((void *)(quram_image + ((unsigned long)(a) - QIMG_BASE)))
#endif

/* bionic / Android-only symbols */
#ifdef QURAM_HYBRID
/* Ghidra drops the variadic arguments of the log calls; the real liblog would format garbage.
 * Logging is not observable decoder behaviour, so it is a no-op here as in runtime.c. */
static inline int quram_nolog(int prio, const char *tag, const char *fmt, ...) { return 0; }
#define __android_log_print quram_nolog   /* a function, so lifted code can also take its address */
#else
int __android_log_print(int prio, const char *tag, const char *fmt, ...);
#endif
void __stack_chk_fail_quram(void);
#define __stack_chk_fail(...) __stack_chk_fail_quram()
#define builtin_strncpy(d, s, n) strncpy((char *)(d), (const char *)(s), (n))
#define Hint_Prefetch(...) ((void)0)
#endif

/* bionic FORTIFY entry points the host libc also implements (glibc *_chk) but no header declares:
 * lifted code takes their address by name */
void *__memcpy_chk(void *d, const void *s, size_t n, size_t dn);
void *__memmove_chk(void *d, const void *s, size_t n, size_t dn);
void *__memset_chk(void *d, int c, size_t n, size_t dn);
ssize_t __read_chk(int fd, void *buf, size_t n, size_t bn);
int __open_2(const char *path, int flags);
/* zlib imports (the host's libz; z_stream has the same LP64 layout): declared here because <zlib.h>'s
 * type names collide with decompiler types. package.py adds -lz when a rebuild uses them. */
int uncompress(unsigned char *dst, unsigned long *dn, const unsigned char *src, unsigned long sn);
int compress(unsigned char *dst, unsigned long *dn, const unsigned char *src, unsigned long sn);
unsigned long crc32(unsigned long crc, const unsigned char *buf, unsigned n);
unsigned long adler32(unsigned long a, const unsigned char *buf, unsigned n);
int inflateInit_(void *strm, const char *version, int size);
int inflateInit2_(void *strm, int wbits, const char *version, int size);
int inflate(void *strm, int flush);
int inflateEnd(void *strm);
int inflateReset(void *strm);
