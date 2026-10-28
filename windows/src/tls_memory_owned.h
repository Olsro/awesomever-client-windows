#ifndef AV_TLS_MEMORY_OWNED_H
#define AV_TLS_MEMORY_OWNED_H
#include <windows.h>
#include "tls_memory.h"
#include "tls_trust.h"
/* Outside loader lock, before publishing TLS bindings. Refuses any image not
 * accepted by the existing owned-client guard. No objects are allocated yet. */
int av_tls_memory_owned_api(HMODULE game,AvTlsMemoryApi *api);
int av_tls_trust_owned_api(HMODULE game,AvTlsTrustApi *api);
#endif
