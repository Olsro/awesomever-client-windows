#ifndef AV_NATIVE_RUNTIME_TLS_H
#define AV_NATIVE_RUNTIME_TLS_H
#include "native_runtime.h"
#include "tls_memory_owned.h"
/* Initialize an immutable callback binding for a live runtime. Stop/quiesce
 * all TLS consumers before freeing runtime or binding storage. */
int av_runtime_tls_binding(AvNativeRuntime *runtime,AvTlsMemoryBinding *binding);
#endif
