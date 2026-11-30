/* AwesomEver module: a small adapter that hands the login state to the game's HTTPS connections so they can use the player certificate.
 */
#include "native_runtime_tls.h"
_Static_assert(AV_NATIVE_PEM_CAPACITY==AV_TLS_PEM_CAPACITY,"TLS snapshot capacity");
static int source(void *runtime,char certificate[AV_TLS_PEM_CAPACITY],char key[AV_TLS_PEM_CAPACITY]) {
    char player_key[44];int ready=av_runtime_credentials(runtime,certificate,key,player_key);
    SecureZeroMemory(player_key,sizeof(player_key));return ready;
}
int av_runtime_tls_binding(AvNativeRuntime *runtime,AvTlsMemoryBinding *binding) {
    if(!binding)return 0;
    ZeroMemory(binding,sizeof(*binding));if(!runtime||!av_tls_memory_owned_api(GetModuleHandleW(NULL),&binding->api))return 0;
    binding->source=source;binding->source_context=runtime;return 1;
}
