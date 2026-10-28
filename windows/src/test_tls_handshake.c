#include "tls_handshake.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static int fault,methods,bios,opened,closed,certs,keys,cert_frees,key_frees,cert_used,key_used;
static int ssl_marker,leaf_marker,key_marker;
static void *method(void){return ++methods==fault?NULL:(void *)(uintptr_t)1;}
static void *new_bio(void *value){assert(value==(void *)(uintptr_t)1);++bios;return fault==10+bios?NULL:(void *)(uintptr_t)(10+bios);}
static long control(void *bio,int command,long flags,void *path){assert(bio);assert(command==108&&flags==3);assert(!strcmp(path,opened?"key":"certificate"));return ++opened==fault-20?0:1;}
static int free_bio(void *bio){assert(bio);++closed;return 1;}
static void *read_cert(void *bio,void **out,void *cb,void *arg){assert(bio&& !out&&!cb&&!arg);++certs;return fault==31?NULL:&leaf_marker;}
static void *read_key(void *bio,void **out,void *cb,void *arg){assert(bio&& !out&&!cb&&!arg);++keys;return fault==32?NULL:&key_marker;}
static void free_cert(void *value){assert(value==&leaf_marker);++cert_frees;}
static void free_key(void *value){assert(value==&key_marker);++key_frees;}
static int use_cert(void *ssl,void *value){assert(ssl==&ssl_marker&&value==&leaf_marker&&keys==1);++cert_used;return fault==41?0:1;}
static int use_key(void *ssl,void *value){assert(ssl==&ssl_marker&&value==&key_marker&&cert_used==1);++key_used;return fault==42?0:1;}
static AvTlsHandshakeApi api={method,new_bio,control,free_bio,read_cert,read_key,free_cert,free_key,use_cert,use_key};
static void trial(int mode) {
    fault=mode;methods=bios=opened=closed=certs=keys=cert_frees=key_frees=cert_used=key_used=0;
    assert(av_tls_handshake_credentials(&ssl_marker,"certificate","key",&api)==(mode==0));
    assert(closed==bios-(mode==11||mode==12));
    assert(cert_frees==(certs>0&&mode!=31));assert(key_frees==(keys>0&&mode!=32));
    if(!mode)assert(cert_used==1&&key_used==1);
    if(mode==32)assert(!cert_used&&!key_used);
    if(mode==41)assert(!key_used);
}
int main(void) {
    int cases[]={0,1,2,11,12,21,22,31,32,41,42};
    for(unsigned i=0;i<sizeof(cases)/sizeof(*cases);i++)trial(cases[i]);
    assert(!av_tls_handshake_credentials(NULL,"certificate","key",&api));
    assert(!av_tls_handshake_credentials(&ssl_marker,"","key",&api));
    assert(!av_tls_handshake_credentials(&ssl_marker,"certificate","",&api));
    assert(!av_tls_handshake_credentials(&ssl_marker,"certificate","key",NULL));
    for(unsigned i=0;i<1000;i++)trial(0);
    puts("{\"passed\":true,\"scenarios\":15,\"successStressIterations\":1000,\"nativeObjectsFreedOnFailure\":true,\"privateSslOnly\":true,\"gameTlsAcceptanceTestedHere\":false}");return 0;
}
