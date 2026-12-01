/* LD_PRELOAD page-guard allocator for confirming heap over-reads / use-after-free in an ORIGINAL library
 * on the phone (no ASan there): every block is right-aligned against a PROT_NONE page and freed blocks
 * become PROT_NONE for good, so the first out-of-bounds or stale access faults at the exact instruction.
 * GUARD_MIN / GUARD_MAX (bytes) restrict guarding to a size range; other sizes go to the real allocator. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define REGION (64ULL << 30)
static char *base; static uintptr_t cur;
static size_t pg, gmin = 1, gmax = 1 << 20, gexact;   /* GUARD_EXACT=n: blocks of exactly n bytes end flush on the guard page (no 16-byte alignment slack) */
static void *(*r_malloc)(size_t), *(*r_calloc)(size_t, size_t), *(*r_realloc)(void *, size_t);
static void (*r_free)(void *);
static size_t (*r_usable)(const void *);
static int (*r_pmemalign)(void **, size_t, size_t);
static void *(*r_memalign)(size_t, size_t);

__attribute__((constructor(101))) static void init(void)
{
    if (base) return;
    pg = sysconf(_SC_PAGESIZE);
    r_malloc = dlsym(RTLD_NEXT, "malloc"); r_calloc = dlsym(RTLD_NEXT, "calloc");
    r_realloc = dlsym(RTLD_NEXT, "realloc"); r_free = dlsym(RTLD_NEXT, "free");
    r_usable = dlsym(RTLD_NEXT, "malloc_usable_size");
    r_pmemalign = dlsym(RTLD_NEXT, "posix_memalign"); r_memalign = dlsym(RTLD_NEXT, "memalign");
    const char *e;
    if ((e = getenv("GUARD_MIN"))) gmin = strtoul(e, 0, 0);
    if ((e = getenv("GUARD_MAX"))) gmax = strtoul(e, 0, 0);
    if ((e = getenv("GUARD_EXACT"))) gexact = strtoul(e, 0, 0);
    char *b = mmap(0, REGION, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    cur = (uintptr_t)b; base = b;
}
static int ours(const void *p) { return base && (char *)p >= base && (char *)p < base + REGION; }
/* [header page: size][data pages, block right-aligned][guard page] */
static void *galloc(size_t n, size_t al)
{
    if (!n) n = 16;
    if (n == gexact) al = 1;
    size_t dp = (n + pg - 1) / pg;
    size_t tot = (dp + 2) * pg;
    char *m = (char *)__atomic_fetch_add(&cur, tot, __ATOMIC_SEQ_CST);
    if (m + tot > base + REGION || mprotect(m, (dp + 1) * pg, PROT_READ | PROT_WRITE)) { errno = ENOMEM; return 0; }
    char *p = (char *)(((uintptr_t)(m + (dp + 1) * pg - n)) & ~(uintptr_t)(al - 1));
    ((size_t *)m)[0] = n; ((size_t *)m)[1] = dp;
    return p;
}
static size_t *hdr(const void *p)
{
    /* a right-aligned block always starts in its first data page */
    return (size_t *)((char *)((uintptr_t)p & ~(uintptr_t)(pg - 1)) - pg);
}
static int want(size_t n) { return base && n >= gmin && n <= gmax; }

void *malloc(size_t n) { if (!r_malloc) init(); return want(n) ? galloc(n, 16) : r_malloc(n); }
void *calloc(size_t a, size_t b)
{
    if (!r_calloc) { static char boot[4096]; static size_t o; void *p = boot + o; o += (a * b + 15) & ~15UL; return p; }
    return want(a * b) ? galloc(a * b, 16) : r_calloc(a, b);       /* fresh pages are zero */
}
void free(void *p)
{
    if (!p) return;
    if (!ours(p)) { if (r_free) r_free(p); return; }
    size_t *h = hdr(p); size_t dp = h[1];
    mprotect((char *)h + pg, dp * pg, PROT_NONE);                 /* stale access faults; header stays readable */
}
size_t malloc_usable_size(const void *p) { return !p ? 0 : ours(p) ? hdr(p)[0] : r_usable(p); }
void *realloc(void *p, size_t n)
{
    if (!p) return malloc(n);
    if (!ours(p) && !want(n)) return r_realloc(p, n);
    size_t old = ours(p) ? hdr(p)[0] : r_usable(p);
    void *q = malloc(n); if (!q) return 0;
    memcpy(q, p, old < n ? old : n); free(p); return q;
}
int posix_memalign(void **out, size_t al, size_t n)
{
    if (!want(n) || al > pg) return r_pmemalign(out, al, n);
    void *p = galloc(n, al < 16 ? 16 : al); if (!p) return ENOMEM; *out = p; return 0;
}
void *memalign(size_t al, size_t n) { return (!want(n) || al > pg) ? r_memalign(al, n) : galloc(n, al < 16 ? 16 : al); }
void *aligned_alloc(size_t al, size_t n) { return memalign(al, n); }
