/* Public API of the rehosted Samsung MKV extractor (libsmkvextractor.so): the Android
 * MediaExtractorPluginApi v3 (frameworks/av/include/media/MediaExtractorPluginApi.h) as plain C,
 * plus the NdkMediaFormat calls used to read track and sample metadata.
 *
 * How media.extractor drives a plugin, and how a harness should:
 *   ExtractorDef def = GETEXTRACTORDEF();
 *   CDataSource src = { readAt, getSize, flags, getUri, handle };   // serves the file bytes
 *   float confidence; void *meta = NULL; FreeMetaFunc freeMeta = NULL;
 *   CreatorFunc create = def.u.v3.sniff(&src, &confidence, &meta, &freeMeta);   // NULL: not MKV
 *   CMediaExtractor *ex = create(&src, meta);
 *   for (size_t t = 0; t < ex->countTracks(ex->data); t++) {
 *       AMediaFormat *fmt = AMediaFormat_new();
 *       ex->getTrackMetaData(ex->data, fmt, t, 0);
 *       CMediaTrack *tr = ex->getTrack(ex->data, t);
 *       tr->start(tr->data, &group);        // the track calls group.add_buffer(handle, max_input_size)
 *       CMediaBuffer *b;
 *       while (tr->read(tr->data, &b, 0, 0) == AMEDIA_OK) { ...; b->release(b->handle); }
 *       tr->stop(tr->data); tr->free(tr->data);
 *   }
 *   ex->free(ex->data);
 *
 * Buffer contract: group.add_buffer(handle, size) asks the host to allocate ONE buffer of exactly
 * `size` bytes; acquire_buffer hands that buffer out (data() = its memory, size() = `size`).
 * The extractor writes each sample into it and sets its range with set_range(). */
#ifndef MEDIA_EXTRACTOR_PLUGIN_H
#define MEDIA_EXTRACTOR_PLUGIN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t media_status_t;           /* AMEDIA_OK = 0, errors are negative */
#define AMEDIA_OK 0
typedef void AMediaFormat;

/* ---- NdkMediaFormat (key/value store for track and sample metadata) ---- */
AMediaFormat *AMediaFormat_new(void);
int AMediaFormat_delete(AMediaFormat *f);
bool AMediaFormat_getInt32(AMediaFormat *f, const char *key, int32_t *out);
bool AMediaFormat_getInt64(AMediaFormat *f, const char *key, int64_t *out);
bool AMediaFormat_getString(AMediaFormat *f, const char *key, const char **out);
bool AMediaFormat_getBuffer(AMediaFormat *f, const char *key, void **data, size_t *size);
extern const char *AMEDIAFORMAT_KEY_MIME;
extern const char *AMEDIAFORMAT_KEY_MAX_INPUT_SIZE;
extern const char *AMEDIAFORMAT_KEY_SAMPLE_RATE;
extern const char *AMEDIAFORMAT_KEY_CHANNEL_COUNT;
extern const char *AMEDIAFORMAT_KEY_BITS_PER_SAMPLE;
extern const char *AMEDIAFORMAT_KEY_PCM_ENCODING;
extern const char *AMEDIAFORMAT_KEY_WIDTH;
extern const char *AMEDIAFORMAT_KEY_HEIGHT;
extern const char *AMEDIAFORMAT_KEY_DURATION;
extern const char *AMEDIAFORMAT_KEY_TIME_US;
extern const char *AMEDIAFORMAT_KEY_IS_SYNC_FRAME;

/* ---- data source: the plugin reads the file only through these callbacks ---- */
typedef struct CDataSource {
    ssize_t (*readAt)(void *handle, off64_t offset, void *data, size_t size);   /* bytes read, 0 at EOF */
    media_status_t (*getSize)(void *handle, off64_t *size);
    uint32_t (*flags)(void *handle);                                            /* 0 */
    bool (*getUri)(void *handle, char *uriString, size_t bufferSize);           /* false */
    void *handle;
} CDataSource;

/* ---- buffers handed out by the host ---- */
typedef struct CMediaBuffer {
    void *handle;
    void (*release)(void *handle);
    void *(*data)(void *handle);
    size_t (*size)(void *handle);
    size_t (*range_offset)(void *handle);
    size_t (*range_length)(void *handle);
    void (*set_range)(void *handle, size_t offset, size_t length);
    AMediaFormat *(*meta_data)(void *handle);
} CMediaBuffer;

typedef struct CMediaBufferGroup {
    void *handle;
    bool (*init)(void *handle, size_t buffers, size_t buffer_size, size_t growthLimit);
    void (*add_buffer)(void *handle, size_t size);
    media_status_t (*acquire_buffer)(void *handle, CMediaBuffer **buffer, bool nonBlocking, size_t requestedSize);
    bool (*has_buffers)(void *handle);
} CMediaBufferGroup;

/* read() options: 0 = next sample */
enum CMediaTrackReadOptions { SEEK_PREVIOUS_SYNC = 0, SEEK_NEXT_SYNC = 1, SEEK_CLOSEST_SYNC = 2,
                              SEEK_CLOSEST = 3, SEEK_FRAME_INDEX = 4, SEEK = 8, NONBLOCKING = 16 };

typedef struct CMediaTrack {
    void *data;
    void (*free)(void *data);
    media_status_t (*start)(void *data, CMediaBufferGroup *bufferGroup);
    media_status_t (*stop)(void *data);
    media_status_t (*getFormat)(void *data, AMediaFormat *format);
    media_status_t (*read)(void *data, CMediaBuffer **buffer, uint32_t options, int64_t seekPosUs);
    bool (*supportsNonBlockingRead)(void *data);
} CMediaTrack;

typedef struct CMediaExtractor {
    void *data;
    void (*free)(void *data);
    size_t (*countTracks)(void *data);
    CMediaTrack *(*getTrack)(void *data, size_t index);
    media_status_t (*getTrackMetaData)(void *data, AMediaFormat *meta, size_t index, uint32_t flags);
    media_status_t (*getMetaData)(void *data, AMediaFormat *meta);
    uint32_t (*flags)(void *data);
    media_status_t (*setMediaCas)(void *data, const uint8_t *casToken, size_t size);
    const char *(*name)(void *data);
} CMediaExtractor;

typedef CMediaExtractor *(*CreatorFunc)(CDataSource *source, void *meta);
typedef void (*FreeMetaFunc)(void *meta);
typedef CreatorFunc (*SnifferFunc)(CDataSource *source, float *confidence, void **meta, FreeMetaFunc *freeMeta);

typedef struct ExtractorDef {
    uint32_t def_version;          /* 3 */
    uint8_t extractor_uuid[16];
    uint32_t extractor_version;
    const char *extractor_name;
    union {
        struct { SnifferFunc sniff; const char **supported_types; } v3;
    } u;
} ExtractorDef;

/* the plugin's only export */
ExtractorDef GETEXTRACTORDEF(void);

#ifdef __cplusplus
}
#endif
#endif
