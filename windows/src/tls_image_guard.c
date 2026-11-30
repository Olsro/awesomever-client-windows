/* AwesomEver module: replaces the original Ronimo cloud addresses inside the game with the community server's, and only when the original bytes match exactly.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "tls_image_guard.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include "bot_name_filter.h"
static const size_t offsets[2]={0xb60228u,0xb603b4u};
static const char *originals[2]={
    "https://ronimouserdatagalactronlive2.cloudapp.net:443/api/",
    "https://ronimoroomsgalactronlive2.cloudapp.net:444/api/"};
static const size_t content_offset=0xb60400u;
static const char content_original[]="https://ronimo.blob.core.windows.net/awesomenauts-live-content/";
static const size_t nat_offsets[2]={0xb4cc0cu,0xb4cbe8u};
static const char *nat_originals[2]={"ronimonatpunchervm.eastus.cloudapp.azure.com","natvmss.eastus.cloudapp.azure.com"};
static int hostname(const unsigned char *s,size_t n) {
    size_t i,start=0;unsigned numeric=1,parts=0;
    if(!n||n>253)return 0;
    for(i=0;i<=n;i++) {
        if(i==n||s[i]=='.') {
            size_t length=i-start;
            if(!length||length>63||s[start]=='-'||s[i-1]=='-')return 0;
            start=i+1;
        } else {
            unsigned char c=s[i];
            if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'))return 0;
            if(c<'0'||c>'9')numeric=0;
        }
    }
    if(numeric) {
        unsigned first=0,v=0;start=0;
        for(i=0;i<=n;i++) {
            if(i==n||s[i]=='.') {
                if(i-start>3||v>255||(i-start>1&&s[start]=='0'))return 0;
                if(!parts)first=v;
                parts++;v=0;start=i+1;
            } else v=v*10+(s[i]-'0');
        }
        if(parts!=4||first>=224||(n==7&&!memcmp(s,"0.0.0.0",7)))return 0;
    }
    return 1;
}
static int nat_slot(const unsigned char *s,size_t capacity) {
    size_t n=0,i;
    while(n<capacity&&s[n])n++;
    if(n==capacity||n>33||!hostname(s,n))return 0;
    for(i=n;i<capacity;i++)if(s[i])return 0;
    return 1;
}
static int endpoint(const unsigned char *slot,size_t capacity) {
    size_t n=0,i,colon=0;unsigned port=0;
    while(n<capacity&&slot[n])n++;
    if(n==capacity||n<16||memcmp(slot,"https://",8)||memcmp(slot+n-5,"/api/",5))return 0;
    for(i=n;i<capacity;i++)if(slot[i])return 0;
    for(i=8;i<n-5;i++)if(slot[i]==':') {if(colon)return 0;colon=i;}
    if(colon<=8||colon>=n-6||colon-8>253)return 0;
    if(!hostname(slot+8,colon-8))return 0;
    for(i=8;i<colon;i++) {
        unsigned char c=slot[i];
        if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return 0;
        if((i==8||slot[i-1]=='.')&&(c=='.'||c=='-'))return 0;
        if((i+1==colon||slot[i+1]=='.')&&c=='-')return 0;
    }
    if(slot[colon-1]=='.'||n-5-colon-1>5)return 0;
    for(i=colon+1;i<n-5;i++) {
        if(slot[i]<'0'||slot[i]>'9')return 0;
        port=port*10+(slot[i]-'0');
    }
    return port>0&&port<=65535;
}
int av_tls_normalize_endpoints(unsigned char *bytes,size_t size) {
    unsigned i;int legacy_nat=1;
    if(!bytes||size>64u*1024*1024)return 0;
    /* Validate both before changing either, including NUL padding. */
    for(i=0;i<2;i++) {
        size_t length=strlen(originals[i])+1;
        if(size<offsets[i]||length>size-offsets[i]||!endpoint(bytes+offsets[i],length))return 0;
    }
    /* Optional live-content redirection uses exactly the already verified
     * userdata origin, followed by live/. Original clients remain valid. */
    if(size<content_offset||sizeof(content_original)>size-content_offset)return 0;
    if(memcmp(bytes+content_offset,content_original,sizeof(content_original))) {
        size_t n=strlen((const char *)bytes+offsets[0]),j;
        if(n+5>=sizeof(content_original)||memcmp(bytes+content_offset,bytes+offsets[0],n)||
            memcmp(bytes+content_offset+n,"live/",5))return 0;
        for(j=n+5;j<sizeof(content_original);j++)if(bytes[content_offset+j])return 0;
    }
    if(size<AV_BOT_FILTER_OFFSET+sizeof(av_bot_filter_original))return 0;
    if(memcmp(bytes+AV_BOT_FILTER_OFFSET,av_bot_filter_original,sizeof(av_bot_filter_original))&&
       memcmp(bytes+AV_BOT_FILTER_OFFSET,av_bot_filter_replacement,sizeof(av_bot_filter_replacement)))return 0;
    /* Legacy packages leave both NAT literals untouched. Network packages
     * replace both with one canonical host. Never normalize a partial pair. */
    for(i=0;i<2;i++) {
        size_t length=strlen(nat_originals[i])+1;
        if(size<nat_offsets[i]||length>size-nat_offsets[i])return 0;
        if(memcmp(bytes+nat_offsets[i],nat_originals[i],length))legacy_nat=0;
    }
    if(!legacy_nat) {
        for(i=0;i<2;i++)if(!nat_slot(bytes+nat_offsets[i],strlen(nat_originals[i])+1))return 0;
        if(strcmp((const char *)bytes+nat_offsets[0],(const char *)bytes+nat_offsets[1]))return 0;
    }
    for(i=0;i<2;i++)memcpy(bytes+offsets[i],originals[i],strlen(originals[i])+1);
    for(i=0;i<2;i++)memcpy(bytes+nat_offsets[i],nat_originals[i],strlen(nat_originals[i])+1);
    memcpy(bytes+content_offset,content_original,sizeof(content_original));
    memcpy(bytes+AV_BOT_FILTER_OFFSET,av_bot_filter_original,sizeof(av_bot_filter_original));
    return 1;
}
#ifdef _WIN32
#include "embedded_image.h"
#include <wincrypt.h>
#include <stdio.h>
static int digest(const unsigned char *bytes,DWORD count,char output[65]) {
    HCRYPTPROV provider=0;HCRYPTHASH hash=0;BYTE value[32];DWORD size=32;int ok=0;
    if(!CryptAcquireContextW(&provider,NULL,NULL,PROV_RSA_AES,CRYPT_VERIFYCONTEXT)||
       !CryptCreateHash(provider,CALG_SHA_256,0,0,&hash)||!CryptHashData(hash,bytes,count,0)||
       !CryptGetHashParam(hash,HP_HASHVAL,value,&size,0)||size!=32)goto done;
    for(unsigned i=0;i<32;i++)sprintf(output+2*i,"%02x",value[i]);
    ok=1;
done:
    if(hash)CryptDestroyHash(hash);
    if(provider)CryptReleaseContext(provider,0);
    return ok;
}
HANDLE av_tls_verified_game(const WCHAR *path,const char *expected_sha256) {
    static const char original[]="dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b";
    static const char laboratory[]="2ffb7e37d4811c0c785aa2ea0f731d28ac00219eba2aa1487b37a52c3a584b9c";
    HANDLE file=INVALID_HANDLE_VALUE;LARGE_INTEGER size;unsigned char *bytes=NULL;DWORD read;char hash[65];int ok=0;
    if(expected_sha256) {
        if(strlen(expected_sha256)!=64)return file;
        for(unsigned i=0;i<64;i++)if(!((expected_sha256[i]>='0'&&expected_sha256[i]<='9')||
            (expected_sha256[i]>='a'&&expected_sha256[i]<='f')))return file;
    }
    file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE)return file;
    if(!GetFileSizeEx(file,&size)||size.QuadPart<=0||size.QuadPart>64*1024*1024)goto done;
    bytes=malloc((size_t)size.QuadPart);if(!bytes)goto done;
    if(!ReadFile(file,bytes,(DWORD)size.QuadPart,&read,NULL)||read!=(DWORD)size.QuadPart||!digest(bytes,read,hash))goto done;
    if(expected_sha256&&strcmp(hash,expected_sha256))goto done;
    if(!strcmp(hash,laboratory))ok=1;
    else {
        if(read>=80&&!memcmp(bytes+read-80,"AVEXE-GRAFT-V2\0\0",16)) {
            char seal[65],declared[65];unsigned char *recovered=NULL;size_t recovered_size=0;
            if(!digest(bytes,read-80,seal))goto done;
            for(unsigned i=0;i<32;i++)sprintf(declared+2*i,"%02x",bytes[read-32+i]);
            if(strcmp(seal,declared)||!av_embedded_recover(bytes,read,&recovered,&recovered_size))goto done;
            free(bytes);bytes=recovered;read=(DWORD)recovered_size;
        }
        if(av_tls_normalize_endpoints(bytes,read)&&digest(bytes,read,hash)&&!strcmp(hash,original))ok=1;
    }
done:
    free(bytes);
    if(!ok) {CloseHandle(file);file=INVALID_HANDLE_VALUE;}
    return file;
}
#endif
