#ifndef AWESOMEVER_NATIVE_TLS_CONTEXT_H
#define AWESOMEVER_NATIVE_TLS_CONTEXT_H
#include <stdint.h>
#if defined(__i386__)
#define AV_TLS_THIS __attribute__((thiscall))
#else
#define AV_TLS_THIS
#endif
typedef void *(AV_TLS_THIS *AvTlsConstructor)(void *,uint32_t,const void *,const void *,const void *,uint32_t,uint32_t,uint32_t,const void *);
typedef int (*AvTlsCertificateFile)(void *,const char *);
typedef int (*AvTlsPrivateKeyFile)(void *,const char *,int);
typedef void (*AvTlsSetVerify)(void *,int,void *);
typedef struct {
    uint32_t usage;
    const void *key,*certificate,*authority;
    uint32_t verification,depth,default_authorities;
    const void *ciphers;
} AvTlsParameters;
enum { AV_TLS_OK=0,AV_TLS_INPUT=10,AV_TLS_CONTEXT=11,AV_TLS_CERTIFICATE=12,AV_TLS_KEY=13,AV_TLS_TRUST=14 };
/* Called only for a newly constructed, unpublished game TLS context. It never
 * mutates an active SSL connection or changes Steam APIs. The adapter installs
 * a separate credential-selection callback before publishing this context. */
int av_tls_construct(void *self,const AvTlsParameters *parameters,
    AvTlsConstructor original,AvTlsCertificateFile certificate,AvTlsPrivateKeyFile key,AvTlsSetVerify verify,
    const char *certificate_path,const char *key_path,void **result);
/* Register a certificate-selection callback only on the newly unpublished
 * owned SSL_CTX. Verification policy is a separate, unchanged callback. */
int av_tls_bind_certificate_callback(void *ssl_context,uintptr_t callback,uintptr_t argument);
/* Construct a verified context whose client certificate is supplied only at
 * handshake time. The context is unpublished until callback binding succeeds. */
int av_tls_construct_callback(void *self,const AvTlsParameters *parameters,
    AvTlsConstructor original,AvTlsSetVerify verify,uintptr_t callback,uintptr_t argument,void **result);
/* Explicit embedded authority: no default/environment/file trust is loaded.
 * Trust installation and certificate callback must both succeed before publish.
 * verify_callback (0 for none) replaces the game's own certificate handler. */
int av_tls_construct_trusted_callback(void *self,const AvTlsParameters *parameters,
    AvTlsConstructor original,AvTlsSetVerify verify,uintptr_t verify_callback,int (*trust)(void *,void *),void *trust_argument,
    uintptr_t callback,uintptr_t argument,void **result);
#endif
