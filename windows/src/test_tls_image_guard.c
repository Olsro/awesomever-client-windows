#include "tls_image_guard.h"
#include "bot_name_filter.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const size_t offsets[]={0xb60228u,0xb603b4u};
static const char *originals[]={
    "https://ronimouserdatagalactronlive2.cloudapp.net:443/api/",
    "https://ronimoroomsgalactronlive2.cloudapp.net:444/api/"};
static const size_t nat_offsets[]={0xb4cc0cu,0xb4cbe8u};
static const char *nat_originals[]={"ronimonatpunchervm.eastus.cloudapp.azure.com","natvmss.eastus.cloudapp.azure.com"};
static void nat(unsigned char *bytes,const char *host) {
    for(unsigned i=0;i<2;i++) {
        size_t capacity=strlen(nat_originals[i])+1;
        assert(!host||strlen(host)<capacity);
        memset(bytes+nat_offsets[i],0,capacity);
        memcpy(bytes+nat_offsets[i],host?host:nat_originals[i],strlen(host?host:nat_originals[i]));
    }
}
static void replace(unsigned char *bytes,unsigned slot,const char *value) {
    size_t capacity=strlen(originals[slot])+1;
    assert(strlen(value)<capacity);
    memset(bytes+offsets[slot],0,capacity);
    memcpy(bytes+offsets[slot],value,strlen(value));
}
int main(void) {
    const size_t co=0xb60400u; const char original_content[]="https://ronimo.blob.core.windows.net/awesomenauts-live-content/";
    size_t size=co+sizeof(original_content);
    unsigned char *bytes=malloc(size),*before=malloc(size);
    const char *accepted[]={"https://a:1/api/","https://192.0.2.2:65535/api/","https://game.example.org:443/api/"};
    const char *rejected[]={"http://game:443/api/","https://game:0/api/","https://game:65536/api/",
        "https://game:999999/api/","https://game:/api/","https://game:x/api/","https://game:+1/api/",
        "https://game:443/API/","https://game:443/api/?x", "https://user@game:443/api/",
        "https://a..b:443/api/","https://.game:443/api/","https://game.:443/api/",
        "https://-game:443/api/","https://game-:443/api/","https://a.-b:443/api/",
        "https://GAME:443/api/","https://[::1]:443/api/","https://game:443:1/api/"};
    assert(bytes&&before);
    assert(!av_tls_normalize_endpoints(NULL,size));
    assert(!av_tls_normalize_endpoints(bytes,64u*1024*1024+1));
    for(unsigned n=0;n<sizeof(accepted)/sizeof(*accepted);n++) {
        memset(bytes,0xa5,size);memcpy(bytes+AV_BOT_FILTER_OFFSET,av_bot_filter_original,sizeof(av_bot_filter_original));nat(bytes,NULL);memcpy(bytes+co,original_content,sizeof(original_content));
        for(unsigned i=0;i<2;i++)replace(bytes,i,accepted[n]);
        memcpy(before,bytes,size);
        assert(av_tls_normalize_endpoints(bytes,size));
        for(unsigned i=0;i<2;i++)memcpy(before+offsets[i],originals[i],strlen(originals[i])+1);
        assert(!memcmp(bytes,before,size)); /* Every other byte is preserved. */
    }
    for(unsigned slot=0;slot<2;slot++) {
        for(unsigned n=0;n<sizeof(rejected)/sizeof(*rejected);n++) {
            for(unsigned i=0;i<2;i++)replace(bytes,i,accepted[0]);
            replace(bytes,slot,rejected[n]);memcpy(before,bytes,size);
            assert(!av_tls_normalize_endpoints(bytes,size));
            assert(!memcmp(bytes,before,size)); /* No partial normalization. */
        }
        for(unsigned i=0;i<2;i++)replace(bytes,i,accepted[0]);
        bytes[offsets[slot]+strlen(originals[slot])]=1;
        memcpy(before,bytes,size);
        assert(!av_tls_normalize_endpoints(bytes,size));
        assert(!memcmp(bytes,before,size));
        memset(bytes+offsets[slot],'x',strlen(originals[slot])+1);
        assert(!av_tls_normalize_endpoints(bytes,size));
    }
    for(unsigned i=0;i<2;i++)replace(bytes,i,accepted[0]);
    memcpy(before,bytes,size);
    assert(!av_tls_normalize_endpoints(bytes,size-1));
    assert(!av_tls_normalize_endpoints(bytes,offsets[0]-1));
    assert(!memcmp(bytes,before,size));
    for(unsigned i=0;i<2;i++)replace(bytes,i,accepted[0]);
    const char *hosts[]={"192.0.2.10","nat.example.org","a","1234567890123456789012345678901.a"};
    for(unsigned n=0;n<sizeof(hosts)/sizeof(*hosts);n++) {
        nat(bytes,hosts[n]);memcpy(before,bytes,size);
        assert(av_tls_normalize_endpoints(bytes,size));
        nat(before,NULL);
        for(unsigned i=0;i<2;i++)memcpy(before+offsets[i],originals[i],strlen(originals[i])+1);
        assert(!memcmp(bytes,before,size));
    }
    const char *bad_hosts[]={"0.0.0.0","224.0.0.1","01.2.3.4","1.2.3.999","a..b","a.",".a","a-","UPPER","x:61111","x/y","https://a"};
    for(unsigned n=0;n<sizeof(bad_hosts)/sizeof(*bad_hosts);n++) {
        nat(bytes,bad_hosts[n]);memcpy(before,bytes,size);
        assert(!av_tls_normalize_endpoints(bytes,size));assert(!memcmp(bytes,before,size));
    }
    for(unsigned slot=0;slot<2;slot++) {
        nat(bytes,"nat.example");bytes[nat_offsets[slot]+2]='x';memcpy(before,bytes,size);
        assert(!av_tls_normalize_endpoints(bytes,size));assert(!memcmp(bytes,before,size));
        nat(bytes,"nat.example");bytes[nat_offsets[slot]+strlen(nat_originals[slot])]=1;
        assert(!av_tls_normalize_endpoints(bytes,size));
        nat(bytes,NULL);bytes[nat_offsets[slot]]^=1;
        assert(!av_tls_normalize_endpoints(bytes,size));
    }
    for(unsigned i=0;i<2;i++)replace(bytes,i,"https://game.example.org:443/api/");
    nat(bytes,"nat.example.org");memset(bytes+co,0,sizeof(original_content));
    memcpy(bytes+co,"https://game.example.org:443/api/live/",sizeof("https://game.example.org:443/api/live/"));
    memcpy(before,bytes,size);assert(av_tls_normalize_endpoints(bytes,size));
    for(unsigned i=0;i<2;i++)memcpy(before+offsets[i],originals[i],strlen(originals[i])+1);
    nat(before,NULL);memcpy(before+co,original_content,sizeof(original_content));assert(!memcmp(bytes,before,size));
    for(unsigned i=0;i<2;i++)replace(bytes,i,"https://game.example.org:443/api/");
    memset(bytes+co,0,sizeof(original_content));memcpy(bytes+co,"https://other.example.org:443/api/live/",sizeof("https://other.example.org:443/api/live/"));
    memcpy(before,bytes,size);assert(!av_tls_normalize_endpoints(bytes,size));assert(!memcmp(bytes,before,size));
    for(unsigned i=0;i<2;i++)replace(bytes,i,"https://game.example.org:443/api/");
    memcpy(bytes+co,original_content,sizeof(original_content));nat(bytes,NULL);
    memcpy(bytes+AV_BOT_FILTER_OFFSET,av_bot_filter_replacement,sizeof(av_bot_filter_replacement));
    memcpy(before,bytes,size);assert(av_tls_normalize_endpoints(bytes,size));
    for(unsigned i=0;i<2;i++)memcpy(before+offsets[i],originals[i],strlen(originals[i])+1);
    memcpy(before+AV_BOT_FILTER_OFFSET,av_bot_filter_original,sizeof(av_bot_filter_original));
    assert(!memcmp(bytes,before,size));
    for(unsigned n=0;n<sizeof(av_bot_filter_replacement);n++) {
        for(unsigned i=0;i<2;i++)replace(bytes,i,"https://game.example.org:443/api/");
        memcpy(bytes+AV_BOT_FILTER_OFFSET,av_bot_filter_replacement,sizeof(av_bot_filter_replacement));
        bytes[AV_BOT_FILTER_OFFSET+n]^=1;memcpy(before,bytes,size);
        assert(!av_tls_normalize_endpoints(bytes,size));assert(!memcmp(bytes,before,size));
    }
    free(bytes);free(before);puts("TLS endpoint normalization passed");return 0;
}
