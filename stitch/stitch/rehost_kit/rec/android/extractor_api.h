/* Flat C API over a rehosted Android media extractor plugin (any library exporting GETEXTRACTORDEF:
 * Samsung's libsmkvextractor / libsaviextractor / libsubextractor, AOSP extractors, ...).
 *
 * The library itself only exports GETEXTRACTORDEF(); everything else is reached through the
 * MediaExtractorPluginApi function-pointer tables (see media_extractor_plugin.h). These calls do
 * exactly what Android's media.extractor does with a plugin, one step per call, so a harness can
 * drive the real parser: open a file image, inspect tracks, start a track, read samples, seek.
 *
 * Every function is safe to call with any session/track index: invalid ones return an error.
 * Sample buffers are allocated with the size the extractor asks for (the track's max-input-size),
 * exactly like the platform, so overruns of that buffer are real overruns. */
#ifndef XTR_API_H
#define XTR_API_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xtr_session xtr_session;

/* Parse a media file image (copied). NULL if the extractor rejects it (sniff/create). */
xtr_session *xtr_open(const uint8_t *data, size_t size);

/* Same, but when the plugin's sniffer leaves the creator meta NULL, pass creator_meta instead: Samsung's
 * subtitle extractor is created by the framework with a string ("<key>: <fps>", the frame rate follows
 * the ':') and parses nothing without one. */
xtr_session *xtr_open_meta(const uint8_t *data, size_t size, const char *creator_meta);
void xtr_close(xtr_session *s);

/* Number of tracks the extractor exposes. */
size_t xtr_track_count(xtr_session *s);

/* Track format: MIME type copied into mime (NUL-terminated, truncated to mime_len), and the
 * sample-buffer size the extractor requests. Returns 0 on success, negative on error. */
int xtr_track_format(xtr_session *s, size_t track, char *mime, size_t mime_len, int32_t *max_input_size);

/* Start a track (the extractor allocates its sample buffer through the host). 0 on success. */
int xtr_track_start(xtr_session *s, size_t track);

/* Read the next sample of a started track. On success returns 0 and stores the sample's
 * presentation time (microseconds) and length; returns non-zero at end of stream or on error. */
int xtr_track_read(xtr_session *s, size_t track, int64_t *time_us, size_t *length);

/* Seek a started track to seek_us (mode: 0 previous sync, 1 next sync, 2 closest sync,
 * 3 closest) and read the sample there. Same return convention as xtr_track_read. */
int xtr_track_seek_read(xtr_session *s, size_t track, int64_t seek_us, int mode, int64_t *time_us, size_t *length);

/* Stop a started track (it can be started again). 0 on success. */
int xtr_track_stop(xtr_session *s, size_t track);

#ifdef __cplusplus
}
#endif
#endif
