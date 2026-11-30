/* AwesomEver module: hooks the game's HTTPS layer so every connection presents the player certificate (mutual TLS).
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "tls_context.h"
#include <string.h>
static uint32_t word(const void *p,unsigned offset) {
    uint32_t n;memcpy(&n,(const char *)p+offset,4);return n;
}
int av_tls_bind_certificate_callback(void *ssl_context,uintptr_t callback,uintptr_t argument) {
    void *cert;uint32_t value,arg;
    if(!ssl_context||!callback||callback>UINT32_MAX||argument>UINT32_MAX)return AV_TLS_INPUT;
    /* Exact 1.0.2j layout confirmed in the owned constructor and client
     * certificate handshake, not inferred from a different platform's ABI. */
#ifdef AV_TLS_TEST_HOST
    extern void *av_tls_test_pointer(uint32_t);
    cert=av_tls_test_pointer(word(ssl_context,0xb0));
#else
    cert=(void *)(uintptr_t)word(ssl_context,0xb0);
#endif
    if(!cert||word(cert,0x144)||word(cert,0x148))return AV_TLS_CONTEXT;
    value=(uint32_t)callback;arg=(uint32_t)argument;
    memcpy((char *)cert+0x148,&arg,4);memcpy((char *)cert+0x144,&value,4);
    return AV_TLS_OK;
}
static int construct_verified(void *self,const AvTlsParameters *p,
    AvTlsConstructor original,AvTlsSetVerify verify,uintptr_t verify_callback,int embedded,void **result,void **ssl_result) {
    void *created,*ssl;uint32_t verification;
    if(result)*result=0;
    if(!self || !p || !original || !verify || !result || !ssl_result || verify_callback>UINT32_MAX ||
       p->usage!=0 || !p->key || !p->certificate || !p->authority || !p->ciphers ||
       word(p->key,16)!=0 || word(p->certificate,16)!=0 || (embedded&&word(p->authority,16)!=0) ||
       (p->verification!=0 && p->verification!=1 && p->verification!=3 && p->verification!=5))
        return AV_TLS_INPUT;
    verification=p->verification?p->verification:1;
    created=original(self,p->usage,p->key,p->certificate,p->authority,
        verification,p->depth,embedded?0:1,p->ciphers);
    if(created!=self || word(created,12)!=verification) return AV_TLS_CONTEXT;
    /* All game pointers are 32-bit, even when the portable policy tests run
     * on an ARM64 host. The fixture uses a synthetic pointer resolver below. */
#ifdef AV_TLS_TEST_HOST
    extern void *av_tls_test_pointer(uint32_t);
    ssl=av_tls_test_pointer(word(created,16));
#else
    ssl=(void *)(uintptr_t)word(created,16);
#endif
    if(!ssl || !(word(ssl,0xc0)&1)) return AV_TLS_CONTEXT;
    /* Use OpenSSL's normal verification result. The game's POCO certificate
     * handler must not be able to waive an invalid server certificate; the
     * only replacement is the server-clock time check (tls_clock.h). */
    verify(ssl,(int)verification,(void *)verify_callback);
    if(word(ssl,0xc0)!=verification || word(ssl,0xe8)!=(uint32_t)verify_callback)return AV_TLS_CONTEXT;
    *result=created;*ssl_result=ssl;return AV_TLS_OK;
}
int av_tls_construct(void *self,const AvTlsParameters *p,
    AvTlsConstructor original,AvTlsCertificateFile certificate,AvTlsPrivateKeyFile key,AvTlsSetVerify verify,
    const char *certificate_path,const char *key_path,void **result) {
    void *created=NULL,*ssl=NULL;if(result)*result=NULL;
    if(!result||!certificate||!key||!certificate_path||!*certificate_path||!key_path||!*key_path)return AV_TLS_INPUT;
    int status=construct_verified(self,p,original,verify,0,0,&created,&ssl);if(status!=AV_TLS_OK)return status;
    if(certificate(ssl,certificate_path)!=1) return AV_TLS_CERTIFICATE;
    /* Loading the certificate first makes OpenSSL's ssl_set_pkey reject a
     * mismatched private key, instead of silently clearing the certificate. */
    if(key(ssl,key_path,1)!=1) return AV_TLS_KEY;
    *result=created;return AV_TLS_OK;
}
int av_tls_construct_callback(void *self,const AvTlsParameters *p,
    AvTlsConstructor original,AvTlsSetVerify verify,uintptr_t callback,uintptr_t argument,void **result) {
    void *created=NULL,*ssl=NULL;if(result)*result=NULL;
    if(!result||!callback||callback>UINT32_MAX||argument>UINT32_MAX)return AV_TLS_INPUT;
    int status=construct_verified(self,p,original,verify,0,0,&created,&ssl);if(status!=AV_TLS_OK)return status;
    status=av_tls_bind_certificate_callback(ssl,callback,argument);
    if(status==AV_TLS_OK)*result=created;
    return status;
}
int av_tls_construct_trusted_callback(void *self,const AvTlsParameters *p,
    AvTlsConstructor original,AvTlsSetVerify verify,uintptr_t verify_callback,int (*trust)(void *,void *),void *trust_argument,
    uintptr_t callback,uintptr_t argument,void **result) {
    void *created=NULL,*ssl=NULL;if(result)*result=NULL;
    if(!result||!trust||!callback||callback>UINT32_MAX||argument>UINT32_MAX)return AV_TLS_INPUT;
    int status=construct_verified(self,p,original,verify,verify_callback,1,&created,&ssl);if(status!=AV_TLS_OK)return status;
    if(!trust(ssl,trust_argument))return AV_TLS_TRUST;
    status=av_tls_bind_certificate_callback(ssl,callback,argument);
    if(status==AV_TLS_OK)*result=created;
    return status;
}
