/* Host runtime for a rehosted Android C++ system library: what libmediandk, libbinder_ndk,
 * libbase, liblog, libutils and bionic provided to the recompiled functions.
 * Semantics follow AOSP; anything that only affects logging or debugging is a no-op. */
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- AMediaFormat: a small typed key/value store ---------------- */
enum { T_I32, T_I64, T_STR, T_BUF };
struct ent { char *key; int type; int64_t i; char *s; void *buf; size_t n; struct ent *next; };
struct fmt { struct ent *head; };

void *AMediaFormat_new(void) { return calloc(1, sizeof(struct fmt)); }

static void ent_free(struct ent *e) { free(e->key); free(e->s); free(e->buf); free(e); }

int AMediaFormat_clear(void *f)
{
    if (!f) return 0;
    struct fmt *m = f;
    for (struct ent *e = m->head, *n; e; e = n) { n = e->next; ent_free(e); }
    m->head = NULL;
    return 0;
}

int AMediaFormat_delete(void *f) { AMediaFormat_clear(f); free(f); return 0; }

static struct ent *find(void *f, const char *k)
{
    if (!f || !k) return NULL;
    for (struct ent *e = ((struct fmt *)f)->head; e; e = e->next)
        if (!strcmp(e->key, k)) return e;
    return NULL;
}

static struct ent *slot(void *f, const char *k, int type)
{
    struct ent *e = find(f, k);
    if (e) { free(e->s); free(e->buf); e->s = NULL; e->buf = NULL; }
    else {
        e = calloc(1, sizeof *e);
        e->key = strdup(k);
        e->next = ((struct fmt *)f)->head;
        ((struct fmt *)f)->head = e;
    }
    e->type = type;
    return e;
}

void AMediaFormat_setInt32(void *f, const char *k, int32_t v) { if (f && k) slot(f, k, T_I32)->i = v; }
void AMediaFormat_setInt64(void *f, const char *k, int64_t v) { if (f && k) slot(f, k, T_I64)->i = v; }
void AMediaFormat_setString(void *f, const char *k, const char *v)
{
    if (f && k) slot(f, k, T_STR)->s = strdup(v ? v : "");
}
void AMediaFormat_setBuffer(void *f, const char *k, const void *d, size_t n)
{
    if (!f || !k) return;
    struct ent *e = slot(f, k, T_BUF);
    e->buf = malloc(n ? n : 1);
    if (d && n) memcpy(e->buf, d, n);
    e->n = n;
}

bool AMediaFormat_getInt32(void *f, const char *k, int32_t *v)
{
    struct ent *e = find(f, k);
    if (!e || e->type != T_I32) return false;
    if (v) *v = (int32_t)e->i;
    return true;
}
bool AMediaFormat_getInt64(void *f, const char *k, int64_t *v)
{
    struct ent *e = find(f, k);
    if (!e || e->type != T_I64) return false;
    if (v) *v = e->i;
    return true;
}
bool AMediaFormat_getString(void *f, const char *k, const char **v)
{
    struct ent *e = find(f, k);
    if (!e || e->type != T_STR) return false;
    if (v) *v = e->s;
    return true;
}
bool AMediaFormat_getBuffer(void *f, const char *k, void **d, size_t *n)
{
    struct ent *e = find(f, k);
    if (!e || e->type != T_BUF) return false;
    if (d) *d = e->buf;
    if (n) *n = e->n;
    return true;
}

int AMediaFormat_copy(void *to, void *from)
{
    if (!to || !from) return -1;
    AMediaFormat_clear(to);
    for (struct ent *e = ((struct fmt *)from)->head; e; e = e->next)
        switch (e->type) {
        case T_I32: AMediaFormat_setInt32(to, e->key, (int32_t)e->i); break;
        case T_I64: AMediaFormat_setInt64(to, e->key, e->i); break;
        case T_STR: AMediaFormat_setString(to, e->key, e->s); break;
        case T_BUF: AMediaFormat_setBuffer(to, e->key, e->buf, e->n); break;
        }
    return 0;
}

/* NDK key names (frameworks/av/media/ndk/NdkMediaFormat.cpp) */
#define K(sym, str) const char *AMEDIAFORMAT_KEY_##sym = str;
K(AAC_PROFILE, "aac-profile") K(BITS_PER_SAMPLE, "bits-per-sample") K(CDTRACKNUMBER, "cdtracknum")
K(CHANNEL_COUNT, "channel-count") K(COLOR_RANGE, "color-range") K(COLOR_STANDARD, "color-standard")
K(COLOR_TRANSFER, "color-transfer") K(CSD_0, "csd-0") K(CSD_1, "csd-1") K(CSD_2, "csd-2")
K(CSD_AVC, "csd-avc") K(CSD_HEVC, "csd-hevc") K(DISPLAY_HEIGHT, "display-height")
K(DISPLAY_WIDTH, "display-width") K(DURATION, "durationUs") K(FRAME_RATE, "frame-rate")
K(HDR_STATIC_INFO, "hdr-static-info") K(HDR10_PLUS_INFO, "hdr10-plus-info") K(HEIGHT, "height")
K(IS_SYNC_FRAME, "is-sync-frame") K(LANGUAGE, "language") K(MAX_INPUT_SIZE, "max-input-size")
K(MIME, "mime") K(PCM_ENCODING, "pcm-encoding") K(ROTATION, "rotation-degrees")
K(SAMPLE_RATE, "sample-rate") K(TIME_US, "timeUs") K(TRACK_ID, "track-id") K(WIDTH, "width")
K(ENCODER_DELAY, "encoder-delay") K(ENCODER_PADDING, "encoder-padding") K(TITLE, "title")
K(ALBUM, "album") K(ARTIST, "artist") K(AUTHOR, "author") K(COMPOSER, "composer") K(GENRE, "genre")
K(YEAR, "year") K(DATE, "date") K(COMPILATION, "compilation") K(ALBUMART, "albumart")
K(LOCATION, "location") K(THUMBNAIL_CSD_HEVC, "thumbnail-csd-hevc") K(TRACK_INDEX, "track-index")
K(SAR_WIDTH, "sar-width") K(SAR_HEIGHT, "sar-height") K(PROFILE, "profile") K(LEVEL, "level")
K(MPEG_USER_DATA, "mpeg-user-data") K(SEI, "sei") K(VALID_SAMPLES, "valid-samples")
K(IS_DEFAULT, "is-default") K(IS_AUTOSELECT, "is-autoselect") K(IS_FORCED_SUBTITLE, "is-forced-subtitle")
K(MAX_BIT_RATE, "max-bitrate") K(BIT_RATE, "bitrate") K(TEMPORAL_LAYER_COUNT, "temporal-layer-count")
K(CRYPTO_MODE, "crypto-mode") K(ALBUMARTIST, "albumartist") K(DISCNUMBER, "discnum") K(DECODING_TIMESTAMP_US, "decoding-timestamp-us")
#undef K

/* ---------------- binder / properties / logging ---------------- */
/* media.extractor runs as uid 1013 (media); the ground-truth driver on the phone runs as shell
 * (2000). REHOST_UID selects which caller the library sees. */
int AIBinder_getCallingUid(void)
{
    const char *u = getenv("REHOST_UID");
    return u ? atoi(u) : 2000;
}
bool GetBoolProperty(void *key, bool dflt) { (void)key; return dflt; }
int __system_property_get(const char *k, char *v) { (void)k; if (v) v[0] = 0; return 0; }
void android_set_abort_message(const char *m) { (void)m; }

void __android_log_assert(const char *cond, const char *tag, const char *fmt, ...)
{
    fprintf(stderr, "[%s] assert: %s\n", tag ? tag : "", cond ? cond : (fmt ? fmt : ""));
    abort();
}

/* clang CFI: the slow-path check needs the original's shadow; the indirect calls it guards
 * all go through vtables our fixups rebuilt, so there is nothing to check here */
void __cfi_slowpath(uint64_t id, void *p) { (void)id; (void)p; }

/* ---------------- bionic FORTIFY ---------------- */
size_t __strlen_chk(const char *s, size_t n)
{
    size_t l = strlen(s);
    if (l >= n) { fprintf(stderr, "FORTIFY: strlen: prevented read past end of buffer\n"); abort(); }
    return l;
}
char *__strncpy_chk2(char *d, const char *s, size_t n, size_t dn, size_t sn)
{
    if (n > dn) { fprintf(stderr, "FORTIFY: strncpy: prevented write past end of buffer\n"); abort(); }
    (void)sn;
    return strncpy(d, s, n);
}
char *__strcpy_chk(char *d, const char *s, size_t dn)
{
    if (strlen(s) >= dn) { fprintf(stderr, "FORTIFY: strcpy: prevented write past end of buffer\n"); abort(); }
    return strcpy(d, s);
}
char *__strcat_chk(char *d, const char *s, size_t dn)
{
    if (strlen(d) + strlen(s) >= dn) { fprintf(stderr, "FORTIFY: strcat: prevented write past end of buffer\n"); abort(); }
    return strcat(d, s);
}

/* clang FORTIFY snprintf overload (bionic): abort if n exceeds the destination object size */
int rehost_fortify_snprintf(char *d, size_t bos, size_t n, const char *fmt, ...)
{
    if (n > bos) { fprintf(stderr, "FORTIFY: snprintf: prevented write past end of buffer\n"); abort(); }
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(d, n, fmt, ap);
    va_end(ap);
    return r;
}

/* ---------------- C++ ABI (renamed in android_decls.h) ---------------- */
int rehost_cxa_guard_acquire(void *g) { return *(volatile char *)g == 0; }
void rehost_cxa_guard_release(void *g) { *(volatile char *)g = 1; }
int rehost_cxa_atexit(void *fn, void *arg, void *dso) { (void)fn; (void)arg; (void)dso; return 0; }
void rehost_cxa_finalize(void *dso) { (void)dso; }
void rehost_cxa_pure_virtual(void) { fprintf(stderr, "pure virtual method called\n"); abort(); }
void rehost_libcpp_verbose_abort(const char *fmt, ...) { fprintf(stderr, "libc++: %s\n", fmt); abort(); }
void *operator_new(size_t n, ...) { void *p = malloc(n ? n : 1); if (!p) abort(); return p; }
void *operator_new__(size_t n, ...) { return operator_new(n); }
void operator_delete(void *p, ...) { free(p); }
void operator_delete__(void *p, ...) { free(p); }

/* ---------------- libc++ shared_ptr control block (std::__shared_weak_count) ----------------
 * layout as libc++: { vptr, long __shared_owners_, long __shared_weak_owners_ }, counts stored as
 * count-1; vtable slots: 0/1 dtors, 2 __on_zero_shared, 3 __get_deleter, 4 __on_zero_shared_weak.
 * The vtable is the library's own (image data, its slots fixed up to the recompiled functions). */
void dtor___shared_weak_count(void *self) { (void)self; }   /* trivial base destructor */
void __release_weak(void *self) {
    long *w = (long *)self + 2;
    if (__atomic_load_n(w, __ATOMIC_ACQUIRE) == 0 || __atomic_sub_fetch(w, 1, __ATOMIC_ACQ_REL) == -1)
        ((void (*)(void *))(*(void ***)self)[4])(self);
}
void *__get_deleter(void *self, const void *type_info) { (void)self; (void)type_info; return NULL; }

/* ---------------- libutils CallStack (RefBase debugging) ---------------- */
void *getCurrentInternal() { return NULL; }
void logStackInternal() {}
void deleteStack() {}

/* ---------------- imports by C++ name the runtime does not provide (gen.py fixups_ext.c) ---------------- */
void quram_missing_import(const char *name) { fprintf(stderr, "quram: called missing import %s\n", name); abort(); }
/* std::nothrow (the nothrow_t tag object: its address is what operator new compares against) */
const char rehost_std_nothrow[1];
