/* Flat C API over the rehosted MKV extractor: media.extractor's plugin call sequence, one step
 * per function (see xtr_api.h). Host-side glue only; all parsing is the rehosted library. */
#define _LARGEFILE64_SOURCE
#include <stdlib.h>
#include <string.h>
#include "media_extractor_plugin.h"
#include "extractor_api.h"

#define XTR_MAX_TRACKS 16

typedef struct {
    uint8_t *mem; size_t cap, off, len; AMediaFormat *meta; int busy;
    CMediaBuffer cbuf;
} xtr_buf;

typedef struct {
    CMediaTrack *tr; int started; xtr_buf buf; CMediaBufferGroup grp;
} xtr_track;

struct xtr_session {
    uint8_t *data; size_t size;
    CDataSource src;
    CMediaExtractor *ex;
    size_t ntracks;
    xtr_track t[XTR_MAX_TRACKS];
};

static ssize_t s_readAt(void *h, off64_t off, void *d, size_t n) {
    xtr_session *s = h;
    if (off < 0 || (size_t)off >= s->size) return 0;
    if (n > s->size - (size_t)off) n = s->size - (size_t)off;
    memcpy(d, s->data + off, n); return (ssize_t)n;
}
static media_status_t s_getSize(void *h, off64_t *sz) { *sz = (off64_t)((xtr_session *)h)->size; return 0; }
static uint32_t s_flags(void *h) { (void)h; return 0; }
static bool s_getUri(void *h, char *u, size_t n) { (void)h; (void)u; (void)n; return false; }

static void b_release(void *h) { ((xtr_buf *)h)->busy = 0; }
static void *b_data(void *h) { return ((xtr_buf *)h)->mem; }
static size_t b_size(void *h) { return ((xtr_buf *)h)->cap; }
static size_t b_roff(void *h) { return ((xtr_buf *)h)->off; }
static size_t b_rlen(void *h) { return ((xtr_buf *)h)->len; }
static void b_setr(void *h, size_t o, size_t l) { ((xtr_buf *)h)->off = o; ((xtr_buf *)h)->len = l; }
static AMediaFormat *b_meta(void *h) { return ((xtr_buf *)h)->meta; }
static bool g_init(void *h, size_t a, size_t b, size_t c) { (void)h; (void)a; (void)b; (void)c; return true; }
static void g_add(void *h, size_t size) {
    xtr_buf *b = h;
    free(b->mem);
    b->mem = malloc(size ? size : 1);   /* exactly the size the extractor asked for */
    b->cap = size; b->off = 0; b->len = size;
    if (!b->meta) b->meta = AMediaFormat_new();
}
static media_status_t g_acquire(void *h, CMediaBuffer **out, bool nb, size_t req) {
    xtr_buf *b = h; (void)nb; (void)req;
    if (!b->mem || b->busy) return -1;
    b->busy = 1; b->off = 0; b->len = b->cap;
    b->cbuf = (CMediaBuffer){b, b_release, b_data, b_size, b_roff, b_rlen, b_setr, b_meta};
    *out = &b->cbuf; return 0;
}
static bool g_has(void *h) { return ((xtr_buf *)h)->mem != NULL; }

xtr_session *xtr_open_meta(const uint8_t *data, size_t size, const char *creator_meta) {
    static ExtractorDef def; static int have;
    if (!have) { def = GETEXTRACTORDEF(); have = 1; }
    xtr_session *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->data = malloc(size ? size : 1);
    if (!s->data) { free(s); return NULL; }
    if (size) memcpy(s->data, data, size);
    s->size = size;
    s->src = (CDataSource){s_readAt, s_getSize, s_flags, s_getUri, s};
    float conf = 0; void *meta = NULL; FreeMetaFunc fm = NULL;
    CreatorFunc create = def.u.v3.sniff(&s->src, &conf, &meta, &fm);
    if (create) s->ex = create(&s->src, meta ? meta : (void *)creator_meta);
    if (meta && fm) fm(meta);
    if (!s->ex) { free(s->data); free(s); return NULL; }
    s->ntracks = s->ex->countTracks(s->ex->data);
    if (s->ntracks > XTR_MAX_TRACKS) s->ntracks = XTR_MAX_TRACKS;
    return s;
}

xtr_session *xtr_open(const uint8_t *data, size_t size) { return xtr_open_meta(data, size, NULL); }

static xtr_track *track(xtr_session *s, size_t i) {
    if (!s || i >= s->ntracks) return NULL;
    xtr_track *t = &s->t[i];
    if (!t->tr) t->tr = s->ex->getTrack(s->ex->data, i);
    return t->tr ? t : NULL;
}

size_t xtr_track_count(xtr_session *s) { return s ? s->ntracks : 0; }

int xtr_track_format(xtr_session *s, size_t i, char *mime, size_t mime_len, int32_t *max_input_size) {
    if (!s || i >= s->ntracks) return -1;
    AMediaFormat *f = AMediaFormat_new();
    int rc = s->ex->getTrackMetaData(s->ex->data, f, i, 0);
    const char *m = NULL;
    if (mime && mime_len) {
        mime[0] = 0;
        if (AMediaFormat_getString(f, AMEDIAFORMAT_KEY_MIME, &m) && m) {
            strncpy(mime, m, mime_len - 1); mime[mime_len - 1] = 0;
        }
    }
    if (max_input_size) { *max_input_size = 0; AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_MAX_INPUT_SIZE, max_input_size); }
    AMediaFormat_delete(f);
    return rc;
}

int xtr_track_start(xtr_session *s, size_t i) {
    xtr_track *t = track(s, i);
    if (!t || t->started) return -1;
    t->grp = (CMediaBufferGroup){&t->buf, g_init, g_add, g_acquire, g_has};
    int rc = t->tr->start(t->tr->data, &t->grp);
    if (rc == 0) t->started = 1;
    return rc;
}

static int do_read(xtr_session *s, size_t i, uint32_t opt, int64_t seek_us, int64_t *time_us, size_t *length) {
    xtr_track *t = track(s, i);
    if (!t || !t->started) return -1;
    CMediaBuffer *b = NULL;
    int rc = t->tr->read(t->tr->data, &b, opt, seek_us);
    if (rc != 0 || !b) return rc ? rc : -1;
    int64_t ts = -1;
    AMediaFormat_getInt64(b->meta_data(b->handle), AMEDIAFORMAT_KEY_TIME_US, &ts);
    if (time_us) *time_us = ts;
    if (length) *length = b->range_length(b->handle);
    b->release(b->handle);
    return 0;
}

int xtr_track_read(xtr_session *s, size_t i, int64_t *time_us, size_t *length) {
    return do_read(s, i, 0, 0, time_us, length);
}

int xtr_track_seek_read(xtr_session *s, size_t i, int64_t seek_us, int mode, int64_t *time_us, size_t *length) {
    return do_read(s, i, SEEK | ((uint32_t)mode & 3), seek_us, time_us, length);
}

int xtr_track_stop(xtr_session *s, size_t i) {
    xtr_track *t = track(s, i);
    if (!t || !t->started) return -1;
    int rc = t->tr->stop(t->tr->data);
    t->started = 0;
    return rc;
}

void xtr_close(xtr_session *s) {
    if (!s) return;
    for (size_t i = 0; i < s->ntracks; i++) {
        xtr_track *t = &s->t[i];
        if (t->tr) {
            if (t->started) t->tr->stop(t->tr->data);
            t->tr->free(t->tr->data);
        }
        free(t->buf.mem);
        if (t->buf.meta) AMediaFormat_delete(t->buf.meta);
    }
    s->ex->free(s->ex->data);
    free(s->data);
    free(s);
}
