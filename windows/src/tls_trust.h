#ifndef AV_TLS_TRUST_H
#define AV_TLS_TRUST_H
#include "tls_memory.h"
#define AV_TLS_TRUST_CERTIFICATES 16
typedef struct {
    AvTlsMemoryApi memory;
    void *(*certificate_store)(void *);
    int (*add_certificate)(void *,void *);
} AvTlsTrustApi;
typedef struct {AvTlsTrustApi api;const char *pem;size_t length;} AvTlsTrustBinding;
typedef struct {AvTlsMemoryBinding credentials;const char *authority;size_t authority_length;} AvTlsTrustedProvider;
/* Only a newly constructed, unpublished context with default/file trust
 * disabled is accepted by the caller. A failure discards that context.
 * Decode the entire bounded bundle before changing its certificate store. */
int av_tls_trust_install(void *context,void *binding);
#endif
