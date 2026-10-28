/* Resolve the selected client library and keep its verified bytes write-locked
 * until after FreeLibrary. No Steam library is redistributed by this helper. */
#ifndef AWESOMEVER_OWNED_STEAM_LIBRARY_H
#define AWESOMEVER_OWNED_STEAM_LIBRARY_H
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define AV_STEAM_DLL_SHA256 "5b6ef90f822209180ed5cafecb90af849ee84bcf6281eeb21be2f89b3b5c89b6"

static int owned_steam_library_path(const wchar_t *game, wchar_t *out) {
    wchar_t canonical[MAX_PATH];
    /* A concrete local drive path avoids current-directory and UNC ambiguity. */
    if (!game || !((game[0]>=L'A' && game[0]<=L'Z') || (game[0]>=L'a' && game[0]<=L'z')) ||
        game[1]!=L':' || game[2]!=L'\\') return 0;
    DWORD length=GetFullPathNameW(game,MAX_PATH,canonical,NULL);
    if (!length || length>=MAX_PATH || length+15>=MAX_PATH) return 0;
    DWORD attrs=GetFileAttributesW(canonical);
    if (attrs==INVALID_FILE_ATTRIBUTES || !(attrs&FILE_ATTRIBUTE_DIRECTORY)) return 0;
    return _snwprintf(out,MAX_PATH,L"%ls%lssteam_api.dll",canonical,
                     canonical[length-1]==L'\\'?L"":L"\\")>=0;
}

static HANDLE owned_steam_library_lock(const wchar_t *path) {
    HANDLE file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    HCRYPTPROV provider=0; HCRYPTHASH hash=0;
    unsigned char bytes[8192],digest[32]; DWORD count=0,size=32;
    char hexadecimal[65]; int ok=0;
    if (file==INVALID_HANDLE_VALUE) return file;
    LARGE_INTEGER length;
    if (!GetFileSizeEx(file,&length) || length.QuadPart<=0 || length.QuadPart>4*1024*1024) goto done;
    if (!CryptAcquireContextW(&provider,NULL,NULL,PROV_RSA_AES,CRYPT_VERIFYCONTEXT) ||
        !CryptCreateHash(provider,CALG_SHA_256,0,0,&hash)) goto done;
    for (;;) {
        if (!ReadFile(file,bytes,sizeof(bytes),&count,NULL)) goto done;
        if (!count) break;
        if (!CryptHashData(hash,bytes,count,0)) goto done;
    }
    if (!CryptGetHashParam(hash,HP_HASHVAL,digest,&size,0) || size!=32) goto done;
    for (unsigned i=0;i<32;++i) sprintf(hexadecimal+2*i,"%02x",digest[i]);
    ok=strcmp(hexadecimal,AV_STEAM_DLL_SHA256)==0;
done:
    SecureZeroMemory(bytes,sizeof(bytes));
    if (hash) CryptDestroyHash(hash);
    if (provider) CryptReleaseContext(provider,0);
    if (!ok) {CloseHandle(file);return INVALID_HANDLE_VALUE;}
    return file;
}
#endif
