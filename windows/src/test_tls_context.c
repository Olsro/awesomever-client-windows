#include "tls_context.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static uint32_t context[6],ssl[120],cert_object[84],empty[6];static int calls,certificate_ok,key_ok,ctor_ok,verify_ok,callback_ok;
static uint32_t expected_verification=1,expected_defaults=1;
static uintptr_t expected_callback;
static int trust_ok;
static const void *cipher;
#ifdef AV_TLS_TEST_HOST
void *av_tls_test_pointer(uint32_t n) {return n==123?ssl:n==456?cert_object:NULL;}
#endif
static void *AV_TLS_THIS original(void *self,uint32_t usage,const void *key,const void *cert,
    const void *ca,uint32_t verification,uint32_t depth,uint32_t defaults,const void *ciphers) {
    assert(self==context && usage==0 && key==empty && cert==empty && ca==empty && ciphers==cipher);
    assert(verification==expected_verification && depth==9 && defaults==expected_defaults);assert(calls++==0);
    context[3]=verification;
#ifdef AV_TLS_TEST_HOST
    context[4]=123;
#else
    context[4]=(uint32_t)(uintptr_t)ssl;
#endif
    ssl[0xc0/4]=verify_ok?verification:0;ssl[0xe8/4]=123;return ctor_ok?self:NULL;
}
static void verify(void *ctx,int mode,void *callback) {
    assert(ctx==ssl && (uint32_t)mode==expected_verification && (uintptr_t)callback==expected_callback && calls++==1);
    if(callback_ok)ssl[0xe8/4]=(uint32_t)(uintptr_t)callback;
}
static int certificate(void *ctx,const char *path) {
    assert(ctx==ssl && !strcmp(path,"client.crt") && calls++==2);return certificate_ok;
}
static int key(void *ctx,const char *path,int format) {
    assert(ctx==ssl && !strcmp(path,"client.key") && format==1 && calls++==3);return key_ok;
}
static int trust(void *ctx,void *argument){assert(ctx==ssl&&argument==cipher&&calls++==2);return trust_ok;}
static void reset(void) {calls=0;certificate_ok=key_ok=ctor_ok=verify_ok=callback_ok=1;memset(context,0,sizeof(context));}
int main(void) {
    AvTlsParameters p={0,empty,empty,empty,0,9,0,"preserved-ciphers"};void *result;int count=0;
    cipher=p.ciphers;empty[5]=15;
    for(int i=0;i<1000;i++) {
        reset();assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_OK);
        assert(result==context && calls==4);count++;
    }
    reset();certificate_ok=0;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_CERTIFICATE && !result && calls==3);count++;
    reset();key_ok=0;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_KEY && !result && calls==4);count++;
    reset();ctor_ok=0;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_CONTEXT && !result && calls==1);count++;
    reset();verify_ok=0;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_CONTEXT && !result && calls==1);count++;
    reset();callback_ok=0;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_CONTEXT && !result && calls==2);count++;
    reset();p.usage=1;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_INPUT && !result && calls==0);count++;
    p.usage=0;empty[4]=1;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_INPUT && !result && calls==0);count++;
    empty[4]=0;p.verification=2;assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_INPUT && !result && calls==0);count++;
    for(unsigned i=1;i<=5;i+=2) {
        reset();p.verification=i;expected_verification=i;
        assert(av_tls_construct(context,&p,original,certificate,key,verify,"client.crt","client.key",&result)==AV_TLS_OK && result==context && calls==4);count++;
    }
#ifdef AV_TLS_TEST_HOST
    ssl[0xb0/4]=456;
#else
    ssl[0xb0/4]=(uint32_t)(uintptr_t)cert_object;
#endif
    memset(cert_object,0,sizeof(cert_object));ssl[0xe8/4]=9876;
    assert(av_tls_bind_certificate_callback(ssl,1234,0)==AV_TLS_OK);
    assert(cert_object[0x144/4]==1234&&cert_object[0x148/4]==0&&ssl[0xe8/4]==9876);
    assert(av_tls_bind_certificate_callback(ssl,5678,0)==AV_TLS_CONTEXT);
    assert(cert_object[0x144/4]==1234&&ssl[0xe8/4]==9876);
    memset(cert_object,0,sizeof(cert_object));cert_object[0x148/4]=1234;
    assert(av_tls_bind_certificate_callback(ssl,5678,0)==AV_TLS_CONTEXT);
    assert(cert_object[0x148/4]==1234&&!cert_object[0x144/4]);
    ssl[0xb0/4]=0;assert(av_tls_bind_certificate_callback(ssl,1234,0)==AV_TLS_CONTEXT);
    assert(av_tls_bind_certificate_callback(NULL,1234,0)==AV_TLS_INPUT);
    assert(av_tls_bind_certificate_callback(ssl,0,0)==AV_TLS_INPUT);
    reset();memset(cert_object,0,sizeof(cert_object));
#ifdef AV_TLS_TEST_HOST
    ssl[0xb0/4]=456;
#else
    ssl[0xb0/4]=(uint32_t)(uintptr_t)cert_object;
#endif
    assert(av_tls_construct_callback(context,&p,original,verify,1234,9876,&result)==AV_TLS_OK);
    assert(result==context&&calls==2&&cert_object[0x144/4]==1234&&cert_object[0x148/4]==9876&&ssl[0xe8/4]==0);
    reset();assert(av_tls_construct_callback(context,&p,original,verify,5678,0,&result)==AV_TLS_CONTEXT&&!result);
    reset();assert(av_tls_construct_callback(context,&p,original,verify,0,0,&result)==AV_TLS_INPUT&&!calls&&!result);
    memset(cert_object,0,sizeof(cert_object));reset();callback_ok=0;
    assert(av_tls_construct_callback(context,&p,original,verify,1234,0,&result)==AV_TLS_CONTEXT&&!result&&!cert_object[0x144/4]);
    expected_defaults=0;trust_ok=1;reset();memset(cert_object,0,sizeof(cert_object));
    assert(av_tls_construct_trusted_callback(context,&p,original,verify,0,trust,(void *)cipher,1234,9876,&result)==AV_TLS_OK);
    assert(result==context&&calls==3&&cert_object[0x144/4]==1234&&cert_object[0x148/4]==9876);
    reset();memset(cert_object,0,sizeof(cert_object));trust_ok=0;
    assert(av_tls_construct_trusted_callback(context,&p,original,verify,0,trust,(void *)cipher,1234,0,&result)==AV_TLS_TRUST&&!result&&!cert_object[0x144/4]);
    uint32_t external[6]={0};external[4]=1;p.authority=external;reset();
    assert(av_tls_construct_trusted_callback(context,&p,original,verify,0,trust,(void *)cipher,1234,0,&result)==AV_TLS_INPUT&&!calls&&!result);
    p.authority=empty;reset();assert(av_tls_construct_trusted_callback(context,&p,original,verify,0,NULL,NULL,1234,0,&result)==AV_TLS_INPUT&&!calls&&!result);
    /* The server-clock verify callback replaces the game's handler exactly. */
    expected_callback=4321;trust_ok=1;reset();memset(cert_object,0,sizeof(cert_object));
    assert(av_tls_construct_trusted_callback(context,&p,original,verify,4321,trust,(void *)cipher,1234,9876,&result)==AV_TLS_OK);
    assert(result==context&&ssl[0xe8/4]==4321&&cert_object[0x144/4]==1234);
    reset();callback_ok=0;memset(cert_object,0,sizeof(cert_object));
    assert(av_tls_construct_trusted_callback(context,&p,original,verify,4321,trust,(void *)cipher,1234,0,&result)==AV_TLS_CONTEXT&&!result&&!cert_object[0x144/4]);
#if UINTPTR_MAX>UINT32_MAX
    reset();assert(av_tls_construct_trusted_callback(context,&p,original,verify,(uintptr_t)UINT32_MAX+1,trust,(void *)cipher,1234,0,&result)==AV_TLS_INPUT&&!calls&&!result);
#endif
    expected_callback=0;
    printf("{\"passed\":true,\"distinctScenarios\":12,\"certificateCallbackBindingScenarios\":10,\"embeddedTrustScenarios\":4,\"verifyCallbackScenarios\":3,\"successStressIterations\":1000,\"totalInvocations\":%d,\"certificateBeforeKey\":true,\"peerVerificationRequired\":true,\"permissiveVerificationCallbackCleared\":true,\"constructorArgumentsPreserved\":true}\n",count+14);return 0;
}
