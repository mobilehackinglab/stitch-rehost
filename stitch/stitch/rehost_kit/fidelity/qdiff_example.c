/* Differential driver: identical source for the original library (Android, NDK) and the
 * rehosted one (Linux). One line per (file, color format, sample size):
 *   <file> c=<fmt> s=<sample> type=<t> w=<w> h=<h> ret=<r> hash=<fnv64 of the whole buffer>
 * The buffer is pre-filled with 0xAA and is larger than any legal output, so writes past
 * the image area change the hash as well. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int QuramGetImageInfoFromBuffer(const unsigned char *buf, int offset, int size, int *w, int *h);
int QuramDecodeBuffer(const unsigned char *buf, void *out, int size, int color_format, int sample);

static uint64_t fnv64(const unsigned char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}

int main(int argc, char **argv)
{
    static const int formats[] = {7, 8, 1};
    static const int samples[] = {1, 2, 4, 8};
    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) { perror(argv[i]); continue; }
        fseek(f, 0, SEEK_END);
        long len = ftell(f);
        fseek(f, 0, SEEK_SET);
        unsigned char *buf = malloc(len ? len : 1);
        if (fread(buf, 1, len, f) != (size_t)len) { fclose(f); free(buf); continue; }
        fclose(f);
        const char *base = strrchr(argv[i], '/') ? strrchr(argv[i], '/') + 1 : argv[i];
        int w = 0, h = 0;
        int type = QuramGetImageInfoFromBuffer(buf, 0, (int)len, &w, &h);
        if (type != 1 || w <= 0 || h <= 0 || (uint64_t)w * h > 4096u * 4096u) {
            printf("%s info type=%d w=%d h=%d\n", base, type, w, h);
            fflush(stdout);
            free(buf);
            continue;
        }
        size_t cap = (size_t)w * h * 4 + 65536;
        unsigned char *out = malloc(cap);
        for (unsigned fi = 0; fi < sizeof formats / sizeof *formats; fi++)
            for (unsigned si = 0; si < sizeof samples / sizeof *samples; si++) {
                memset(out, 0xAA, cap);
                int r = QuramDecodeBuffer(buf, out, (int)len, formats[fi], samples[si]);
                const char *dump = getenv("QDIFF_DUMP");   /* "<file> <c> <s> <path>": keep this buffer */
                if (dump) {
                    char df[256], dp[256]; int dc, ds;
                    if (sscanf(dump, "%255s %d %d %255s", df, &dc, &ds, dp) == 4 && !strcmp(df, base) &&
                        dc == formats[fi] && ds == samples[si]) {
                        FILE *o = fopen(dp, "wb");
                        if (o) { fwrite(out, 1, cap, o); fclose(o); }
                    }
                }
                printf("%s c=%d s=%d type=%d w=%d h=%d ret=%d hash=%016llx\n", base, formats[fi],
                       samples[si], type, w, h, r, (unsigned long long)fnv64(out, cap));
                fflush(stdout);
            }
        free(out);
        free(buf);
    }
    return 0;
}
