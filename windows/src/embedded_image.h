#ifndef AV_EMBEDDED_IMAGE_H
#define AV_EMBEDDED_IMAGE_H
#include <stddef.h>
/* Build-time envelope V2 only. Caller must first verify its SHA-256 seal and
 * afterward hash the recovered original against the pinned owned executable.
 * A seal detects corruption; it is not a signature or a publisher trust root.
 * Returns a newly allocated reconstruction only after structural validation. */
int av_embedded_recover(const unsigned char *bytes,size_t size,
                        unsigned char **original,size_t *original_size);
#endif
