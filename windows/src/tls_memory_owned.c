/* AwesomEver module: provides the game's HTTPS layer with the certificate and key at handshake time, straight from the login state, without touching disk.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "tls_memory_owned.h"
#include "tls_image_guard.h"
#include <stdint.h>
#include <string.h>
int av_tls_memory_owned_api(HMODULE game,AvTlsMemoryApi *out) {
    WCHAR path[MAX_PATH];HANDLE file;uintptr_t image=(uintptr_t)game;
    if(!out)return 0;
    memset(out,0,sizeof(*out));if(!game||game!=GetModuleHandleW(NULL))return 0;
    DWORD length=GetModuleFileNameW(game,path,MAX_PATH);if(!length||length>=MAX_PATH)return 0;
    file=av_tls_verified_game(path,NULL);if(file==INVALID_HANDLE_VALUE)return 0;
    CloseHandle(file);
    static const struct {uint32_t rva;unsigned length;unsigned char bytes[8];} functions[]={
        {0x90ba20,7,{0x57,0x8b,0x7c,0x24,0x08,0x85,0xff}}, /* BIO_new_mem_buf */
        {0x8f27a0,8,{0x56,0x8b,0x74,0x24,0x08,0x85,0xf6,0x75}},
        {0x9006b0,8,{0xff,0x74,0x24,0x10,0xff,0x74,0x24,0x10}},
        {0x8f4eb0,5,{0xb8,0x18,0x04,0x00,0x00}},
        {0x8f69b0,1,{0x68}},
        {0x8fb1e0,8,{0x56,0x8b,0x74,0x24,0x08,0x85,0xf6,0x74}},
        {0x8c9dc0,7,{0x83,0x7c,0x24,0x08,0,0x75,0x1b}},
        {0x8c9d50,7,{0x83,0x7c,0x24,0x08,0,0x75,0x1e}}
    };
    for(unsigned i=0;i<sizeof(functions)/sizeof(*functions);i++)
        if(memcmp((void *)(image+functions[i].rva),functions[i].bytes,functions[i].length))return 0;
    *out=(AvTlsMemoryApi){
        (void *(*)(const void *,int))(image+0x90ba20),(int (*)(void *))(image+0x8f27a0),
        (void *(*)(void *,void **,AvTlsPasswordCallback,void *))(image+0x9006b0),
        (void *(*)(void *,void **,AvTlsPasswordCallback,void *))(image+0x8f4eb0),
        (void (*)(void *))(image+0x8f69b0),(void (*)(void *))(image+0x8fb1e0),
        (int (*)(void *,void *))(image+0x8c9dc0),(int (*)(void *,void *))(image+0x8c9d50)};
    return 1;
}
static void *certificate_store(void *context) {
    uint32_t pointer=0;if(context)memcpy(&pointer,(char *)context+0x0c,4);
    return (void *)(uintptr_t)pointer;
}
int av_tls_trust_owned_api(HMODULE game,AvTlsTrustApi *out) {
    /* SSL_CTX_new at RVA 0x8c6320 writes X509_STORE_new to +0x0c.
     * X509_STORE_add_cert at RVA 0x8fb940 matches x509_lu.c, including
     * X509_F_X509_STORE_ADD_CERT=124 and duplicate-certificate error 101. */
    static const unsigned char prefix[]={0x53,0x8b,0x5c,0x24,0x0c,0x57};
    if(!out)return 0;
    memset(out,0,sizeof(*out));
    if(!av_tls_memory_owned_api(game,&out->memory)||
       memcmp((char *)game+0x8fb940,prefix,sizeof(prefix)))return 0;
    out->certificate_store=certificate_store;
    out->add_certificate=(int (*)(void *,void *))((uintptr_t)game+0x8fb940);
    return 1;
}
