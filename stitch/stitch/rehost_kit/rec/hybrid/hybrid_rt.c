/* Swap-in verification runtime (see build_hybrid.py).
 *   QSWAP=name[,name...]   swap these rehosted functions into the original library
 *   QSWAP=ALL              swap every rehosted function
 *   QSWAP_EXCEPT=name,...  with ALL: keep these original
 * Unset QSWAP: nothing swapped (sanity check that loading the hybrid changes nothing). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <signal.h>
#include <ucontext.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "hybrid.h"

#ifndef HYB_ORIG_NAME   /* soname of the original library (build_hybrid.py passes it) */
#define HYB_ORIG_NAME "libimagecodec.quram.so"
#endif

unsigned char *quram_orig_base;
static unsigned char *hyb_base;

static uintptr_t strip_pac(uintptr_t a)
{   /* return addresses on the stack carry pointer-authentication bits */
    register uintptr_t x30 __asm__("x30") = a;
    __asm__("hint #7" : "+r"(x30));   /* xpaclri */
    return x30;
}

static void hyb_where(const char *what, uintptr_t a)
{
    a = strip_pac(a);   /* "orig+0x.." / "rehost+0x.." offsets: symbolized on the host (functions.tsv / llvm-symbolizer) */
    Dl_info di;
    if (dladdr((void *)a, &di) && di.dli_fname && strstr(di.dli_fname, HYB_ORIG_NAME))
        fprintf(stderr, "hybrid-crash %s orig+0x%lx\n", what, (unsigned long)(a - (uintptr_t)quram_orig_base));
    else if (dladdr((void *)a, &di) && di.dli_fname && strstr(di.dli_fname, "libqhybrid.so"))
        fprintf(stderr, "hybrid-crash %s rehost+0x%lx\n", what, (unsigned long)(a - (uintptr_t)hyb_base));
    else
        fprintf(stderr, "hybrid-crash %s %s+0x%lx\n", what, di.dli_fname ? di.dli_fname : "?", (unsigned long)(a - (uintptr_t)di.dli_fbase));
}

static void hyb_crash(int sig, siginfo_t *si, void *uc_)
{
    ucontext_t *uc = uc_;
    fprintf(stderr, "hybrid-crash signal %d fault_addr %p\n", sig, si->si_addr);
    hyb_where("pc", uc->uc_mcontext.pc);
    hyb_where("lr", uc->uc_mcontext.regs[30]);
    uintptr_t *fp = (uintptr_t *)uc->uc_mcontext.regs[29];
    for (int i = 0; i < 16 && fp && ((uintptr_t)fp & 7) == 0; i++) {
        hyb_where("frame", fp[1]);
        if ((uintptr_t *)fp[0] <= fp) break;
        fp = (uintptr_t *)fp[0];
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

void __stack_chk_fail_quram(void) { abort(); }

static int find_base(struct dl_phdr_info *i, size_t n, void *d)
{
    (void)n; (void)d;
    if (i->dlpi_name && strstr(i->dlpi_name, HYB_ORIG_NAME)) {
        quram_orig_base = (unsigned char *)i->dlpi_addr;
        return 1;
    }
    return 0;
}

static int listed(const char *list, const char *name)
{
    size_t n = strlen(name);
    for (const char *p = list; p && *p;) {
        const char *e = strchr(p, ',');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == n && !strncmp(p, name, n)) return 1;
        p = e ? e + 1 : 0;
    }
    return 0;
}

static int patch(unsigned char *at, void *to)
{
    long pg = sysconf(_SC_PAGESIZE);
    uintptr_t lo = (uintptr_t)at & ~(pg - 1), hi = ((uintptr_t)at + 16 + pg - 1) & ~(pg - 1);
    if (mprotect((void *)lo, hi - lo, PROT_READ | PROT_WRITE | PROT_EXEC)) return -1;
    uint32_t code[2] = {0x58000050u /* ldr x16, #8 */, 0xd61f0200u /* br x16 */};
    memcpy(at, code, 8);
    memcpy(at + 8, &to, 8);
    __builtin___clear_cache((char *)at, (char *)at + 16);
    mprotect((void *)lo, hi - lo, PROT_READ | PROT_EXEC);
    return 0;
}

static void hybrid_fini(void)   /* atexit: bionic does not run a preloaded library's fini_array at exit */
{
    if (!getenv("QSWAP_COUNTS")) return;
    for (const struct qsym *s = qsyms; s->name; s++)
        if (s->cnt && *s->cnt) fprintf(stderr, "hybrid-count %s %lu\n", s->name, *s->cnt);
}

__attribute__((constructor)) static void hybrid_init(void)
{
    dl_iterate_phdr(find_base, 0);
    if (!quram_orig_base) { fprintf(stderr, "hybrid: original library not loaded\n"); abort(); }
    atexit(hybrid_fini);
    Dl_info self;
    if (dladdr((void *)hybrid_init, &self)) hyb_base = self.dli_fbase;
    struct sigaction sa = {0};
    sa.sa_sigaction = hyb_crash;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    for (int sg = 1; sg < 32; sg++)
        if (sg == SIGSEGV || sg == SIGBUS || sg == SIGABRT || sg == SIGILL || sg == SIGFPE || sg == SIGTERM) sigaction(sg, &sa, 0);
    const char *sw = getenv("QSWAP"), *ex = getenv("QSWAP_EXCEPT");
    int all = sw && !strcmp(sw, "ALL"), n = 0;
    for (const struct qsym *s = qsyms; s->name; s++) {
        *s->slot = quram_orig_base + s->vaddr;
        if (!s->rh || !(all ? !listed(ex, s->name) : listed(sw, s->name))) continue;
        if (s->size && s->size < 16) { fprintf(stderr, "hybrid: %s too small to patch\n", s->name); continue; }
        *s->slot = s->rh;
        if (patch(quram_orig_base + s->vaddr, s->rh)) { perror("hybrid: mprotect"); abort(); }
        n++;
    }
    if (getenv("QSWAP_VERBOSE")) fprintf(stderr, "hybrid: base %p, %d functions swapped in\n", quram_orig_base, n);
}
