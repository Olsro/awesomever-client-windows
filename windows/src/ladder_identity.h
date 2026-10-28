#ifndef AV_LADDER_IDENTITY_H
#define AV_LADDER_IDENTITY_H
#include <stddef.h>
#include <stdint.h>
#define AV_LADDER_IDENTITY_BYTES 16384
/* Per-request CurrentUser DPAPI P12, never a persisted Windows key-store entry.
 * Failure clears the entire caller-owned buffer and never permits anonymous TLS. */
int av_ladder_identity_load(const char *path,uint8_t *bytes,size_t *size);
void av_ladder_identity_clear(uint8_t *bytes,size_t size);
#endif
