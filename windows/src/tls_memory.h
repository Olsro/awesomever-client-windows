#ifndef AV_TLS_MEMORY_H
#define AV_TLS_MEMORY_H
#include <stddef.h>
#define AV_TLS_PEM_CAPACITY 16384
typedef int (*AvTlsPasswordCallback)(char *,int,int,void *);
/* Every function below belongs to the game's own OpenSSL image. PEM bytes
 * cross the boundary; OpenSSL objects, allocators and CRT streams never do. */
typedef struct {
    void *(*memory_bio)(const void *,int);
    int (*free_bio)(void *);
    void *(*read_certificate)(void *,void **,AvTlsPasswordCallback,void *);
    void *(*read_private_key)(void *,void **,AvTlsPasswordCallback,void *);
    void (*free_certificate)(void *);
    void (*free_private_key)(void *);
    int (*use_certificate)(void *,void *);
    int (*use_private_key)(void *,void *);
} AvTlsMemoryApi;
/* Source copies a coherent, currently admitted pair. It must return zero on
 * expiry/revocation/stop and must never block on network activity. */
typedef int (*AvTlsCredentialSource)(void *,char [AV_TLS_PEM_CAPACITY],char [AV_TLS_PEM_CAPACITY]);
typedef struct {AvTlsMemoryApi api;AvTlsCredentialSource source;void *source_context;} AvTlsMemoryBinding;
/* Certificate callback for a handshake-private SSL object. Zero aborts the
 * handshake; it never falls back to anonymous TLS or changes SSL_CTX. */
int av_tls_memory_select(void *ssl,void *binding);
int av_tls_memory_credentials(void *ssl,const char *certificate,size_t certificate_length,
    const char *key,size_t key_length,const AvTlsMemoryApi *api);
#endif
