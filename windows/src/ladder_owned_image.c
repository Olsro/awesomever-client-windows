/* AwesomEver module: checks that ranking data is only written into the verified original game image.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "ladder_owned_image.h"
#include "tls_image_guard.h"
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <string.h>
static const uint8_t owned_hash[4][32]={
    {0xdd,0x36,0x48,0xfe,0x99,0xee,0x28,0x53,0xea,0x90,0x72,0x9c,0x10,0xc1,0x86,0x72,
     0x88,0xe4,0xce,0xca,0x23,0x14,0xd0,0x7d,0x93,0x42,0xd5,0x4d,0x98,0x23,0x7b,0x9b},
    {0xd1,0x49,0xdb,0x47,0x44,0x81,0x2d,0xe6,0xba,0x4f,0x51,0x2f,0xb2,0x53,0x10,0xf3,
     0xb6,0x81,0x21,0x19,0x13,0x7d,0x73,0x3a,0xd4,0x57,0xfc,0xa0,0x5e,0x5a,0x35,0x7a},
    /* Exact reversible 15-byte candidates; no arbitrary patched image. */
    {0xe6,0x89,0x7c,0x4a,0xcb,0x0e,0x7f,0x88,0x16,0xd5,0x72,0xa8,0xe2,0x3a,0x70,0xd4,
     0xc0,0xc6,0x56,0xca,0xca,0xc2,0xb3,0x54,0xe6,0x9b,0x54,0xc6,0xca,0xfd,0x86,0xbe},
    {0x2f,0xfb,0x7e,0x37,0xd4,0x81,0x1c,0x0c,0x78,0x5a,0xa2,0xea,0x0f,0x73,0x1d,0x28,
     0xac,0x00,0x21,0x9e,0xba,0x2a,0xa1,0x48,0x7b,0x37,0xa5,0x2c,0x3a,0x58,0x4b,0x9c}
};
int av_ladder_owned_image(const wchar_t *path) {
    HANDLE file=INVALID_HANDLE_VALUE; HCRYPTPROV provider=0;
    HCRYPTHASH hash=0; BYTE buffer[16384],digest[32]; DWORD read=0,size=32,total=0;
    int valid=0;
    if(!path || !path[0]) return 0;
    file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE) goto done;
    if(!CryptAcquireContextW(&provider,NULL,NULL,PROV_RSA_AES,CRYPT_VERIFYCONTEXT) ||
       !CryptCreateHash(provider,CALG_SHA_256,0,0,&hash)) goto done;
    for(;;) {
        if(!ReadFile(file,buffer,sizeof(buffer),&read,NULL)) goto done;
        if(!read) break;
        total+=read; if(total>64*1024*1024 || !CryptHashData(hash,buffer,read,0)) goto done;
    }
    if(!CryptGetHashParam(hash,HP_HASHVAL,digest,&size,0) || size!=32) goto done;
    if(!memcmp(digest,owned_hash[0],32)||!memcmp(digest,owned_hash[1],32)) valid=1;
    else if(!memcmp(digest,owned_hash[2],32)||!memcmp(digest,owned_hash[3],32)) valid=2;
done:
    if(hash) CryptDestroyHash(hash);
    if(provider) CryptReleaseContext(provider,0);
    if(file!=INVALID_HANDLE_VALUE) CloseHandle(file);
    SecureZeroMemory(buffer,sizeof(buffer));
    if(!valid) {
        /* The distributed patch changes bounded HTTPS and paired NAT hostname slots.
         * Reuse the launcher's pinned-original verifier, retaining coverage of
         * every code byte. Preserve variant 2 for the exact legacy lab images. */
        file=av_tls_verified_game(path,NULL);
        if(file!=INVALID_HANDLE_VALUE) {valid=1;CloseHandle(file);}
    }
    return valid;
}
