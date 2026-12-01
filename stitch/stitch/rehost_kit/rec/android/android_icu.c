/* libandroidicu: Android exports ICU's C API with an `_android` suffix (ucnv_open_android, ...). On the
 * host these forward to the system ICU (libicuuc / libicui18n), so charset detection and conversion
 * behave like the device's ICU rather than a hand-written approximation. Only linked when a rebuilt
 * library uses them; package.py then adds -licui18n -licuuc. */
#if __has_include(<unicode/ucnv.h>)
#include <unicode/ucnv.h>
#include <unicode/ucsdet.h>

UConverter *ucnv_open_android(const char *name, UErrorCode *err) { return ucnv_open(name, err); }
void ucnv_close_android(UConverter *c) { ucnv_close(c); }
void ucnv_convertEx_android(UConverter *t, UConverter *s, char **target, const char *tlim, const char **source,
                            const char *slim, UChar *pstart, UChar **psrc, UChar **ptgt, const UChar *plim,
                            UBool reset, UBool flush, UErrorCode *err) {
    ucnv_convertEx(t, s, target, tlim, source, slim, pstart, psrc, ptgt, plim, reset, flush, err);
}
UCharsetDetector *ucsdet_open_android(UErrorCode *err) { return ucsdet_open(err); }
void ucsdet_close_android(UCharsetDetector *d) { ucsdet_close(d); }
void ucsdet_setText_android(UCharsetDetector *d, const char *text, int32_t len, UErrorCode *err) {
    ucsdet_setText(d, text, len, err);
}
const UCharsetMatch **ucsdet_detectAll_android(UCharsetDetector *d, int32_t *found, UErrorCode *err) {
    return ucsdet_detectAll(d, found, err);
}
const UCharsetMatch *ucsdet_detect_android(UCharsetDetector *d, UErrorCode *err) { return ucsdet_detect(d, err); }
const char *ucsdet_getName_android(const UCharsetMatch *m, UErrorCode *err) { return ucsdet_getName(m, err); }
int32_t ucsdet_getConfidence_android(const UCharsetMatch *m, UErrorCode *err) { return ucsdet_getConfidence(m, err); }
#endif
