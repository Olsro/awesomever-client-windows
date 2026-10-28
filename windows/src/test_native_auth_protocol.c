#include "native_auth_protocol.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static const char key[]="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
static const char hash[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static int empty(const void *bytes,size_t size){const unsigned char *p=bytes;for(size_t i=0;i<size;i++)if(p[i])return 0;return 1;}
int main(void) {
    AvAuthReply reply;char out[AV_AUTH_REQUEST_CAPACITY],json[2048],csr[AV_NATIVE_PEM_CAPACITY];size_t length;
    unsigned char ticket[2560];memset(ticket,0x73,sizeof(ticket));
    AvNativeIdentity *id=av_identity_new();assert(id&&av_identity_csr(id,csr,sizeof(csr)));
    for(int op=AV_AUTH_BOOTSTRAP;op<=AV_AUTH_STATUS;op++) {
        assert(av_auth_request((enum AvAuthOperation)op,ticket,sizeof(ticket),csr,key,hash,out,&length));
        assert(length==strlen(out)&&length<AV_AUTH_REQUEST_CAPACITY);
        assert((strstr(out,"\"ticket\"")!=NULL)==(op==0||op==1||op==3));
        assert((strstr(out,"\"csr\"")!=NULL)==(op==0||op==2||op==3));
        if(op!=0)assert(strstr(out,key));
    }
    assert(!av_auth_request(AV_AUTH_BOOTSTRAP,ticket,31,csr,key,hash,out,&length)&&!length&&empty(out,sizeof(out)));
    assert(!av_auth_request(AV_AUTH_BOOTSTRAP,ticket,2561,csr,key,hash,out,&length));
    assert(!av_auth_request(AV_AUTH_RENEW,ticket,32,NULL,"short",hash,out,&length));
    assert(!av_auth_request(AV_AUTH_RENEW,ticket,32,NULL,key,"bad",out,&length));
    assert(!av_auth_request(AV_AUTH_BOOTSTRAP,ticket,32,"not a CSR",NULL,NULL,out,&length));
    assert(!av_auth_request((enum AvAuthOperation)99,ticket,32,csr,key,hash,out,&length));
    assert(av_auth_reply(AV_AUTH_STATUS," {\"active\": true}\n",18,&reply)&&reply.active);
    snprintf(json,sizeof(json),"{\"certificatePem\":\"CERT\\nLINE\\u000a\",\"authorityPem\":\"CA\",\"fingerprint\":\"%s\",\"playerKey\":\"%s\",\"expiresAt\":1791456000000}",hash,key);
    length=strlen(json);assert(av_auth_reply(AV_AUTH_BOOTSTRAP,json,length,&reply));
    assert(!strcmp(reply.certificate,"CERT\nLINE\n")&&!strcmp(reply.player_key,key)&&reply.expires==INT64_C(1791456000000));
    assert(av_auth_reply(AV_AUTH_RECOVER,json,length,&reply));
    for(size_t i=0;i<length;i++){assert(!av_auth_reply(AV_AUTH_BOOTSTRAP,json,i,&reply));assert(empty(&reply,sizeof(reply)));}
    snprintf(json,sizeof(json),"{\"fingerprint\":\"%s\",\"expiresAt\":1791456000000,\"certificateExpiresAt\":1791466000000}",hash);
    assert(av_auth_reply(AV_AUTH_RENEW,json,strlen(json),&reply));
    snprintf(json,sizeof(json),"{\"certificatePem\":\"CERT\",\"authorityPem\":\"CA\",\"fingerprint\":\"%s\",\"expiresAt\":1791456000000,\"previousAcceptedUntil\":1791455000000}",hash);
    assert(av_auth_reply(AV_AUTH_ROTATE,json,strlen(json),&reply));
    const char *bad[]={"{}","[]","{\"active\":false}","{\"active\":1}","{\"active\":\"true\"}",
        "{\"active\":true,\"active\":true}","{\"active\":true,\"extra\":true}","{\"active\":true,}",
        "{\"active\":true}[]","{\"active\":true}x","{\"active\\u0000\":true}","{\"act\\u0080ve\":true}",
        "{\"active\":null}","{\"active\":truee}","{\"active\":{}}","{\"active\":true}\0"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        memset(&reply,0xff,sizeof(reply));
        size_t n=strlen(bad[i]);if(i==sizeof(bad)/sizeof(*bad)-1)n++;
        assert(!av_auth_reply(AV_AUTH_STATUS,bad[i],n,&reply));assert(empty(&reply,sizeof(reply)));
    }
    const char *numbers[]={"0","-1","1.0","1e9","01","9223372036854775808","null","\"12\""};
    for(unsigned i=0;i<sizeof(numbers)/sizeof(*numbers);i++) {
        snprintf(json,sizeof(json),"{\"fingerprint\":\"%s\",\"expiresAt\":%s,\"certificateExpiresAt\":1791466000000}",hash,numbers[i]);
        assert(!av_auth_reply(AV_AUTH_RENEW,json,strlen(json),&reply));
    }
    /* Deterministic malformed-byte corpus exercises bounds, escapes and EOF. */
    uint32_t seed=17;
    for(unsigned trial=0;trial<10000;trial++) {
        size_t n=trial%sizeof(json);
        for(size_t i=0;i<n;i++){seed=seed*1664525u+1013904223u;json[i]=(char)(seed>>24);}
        assert(!av_auth_reply(AV_AUTH_BOOTSTRAP,json,n,&reply));
    }
    av_identity_free(id);av_auth_clear(out,sizeof(out));
    puts("PASS native auth protocol: request schemas, strict replies, truncation, duplicate fields, integers and malformed-byte corpus");return 0;
}
