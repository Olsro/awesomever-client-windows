/* Laboratory adapter only. Supplies disposable fixture PEM from protected
 * files to test the actual game's memory BIO ABI. Never package for players. */
#define av_native_tls_install av_native_tls_install_legacy
#include "tls_loader.c"
#undef av_native_tls_install
static int load_pem(HANDLE file,char output[AV_TLS_PEM_CAPACITY]) {
    DWORD read;LARGE_INTEGER size;
    return GetFileSizeEx(file,&size)&&size.QuadPart>0&&size.QuadPart<AV_TLS_PEM_CAPACITY&&
        ReadFile(file,output,(DWORD)size.QuadPart,&read,NULL)&&read==(DWORD)size.QuadPart;
}
static int fixture(void *ignored,char cert[AV_TLS_PEM_CAPACITY],char key[AV_TLS_PEM_CAPACITY]) {
    (void)ignored;HANDLE c=credential(certificate_path,"-----BEGIN CERTIFICATE-----",AV_TLS_PEM_CAPACITY);
    HANDLE k=credential(key_path,"-----BEGIN PRIVATE KEY-----",AV_TLS_PEM_CAPACITY);
    int ok=0;
    /* credential() checked the prefix and advanced the file position. */
    if(c!=INVALID_HANDLE_VALUE&&k!=INVALID_HANDLE_VALUE&&SetFilePointer(c,0,NULL,FILE_BEGIN)!=INVALID_SET_FILE_POINTER&&
       SetFilePointer(k,0,NULL,FILE_BEGIN)!=INVALID_SET_FILE_POINTER)ok=load_pem(c,cert)&&load_pem(k,key);
    if(c!=INVALID_HANDLE_VALUE)CloseHandle(c);
    if(k!=INVALID_HANDLE_VALUE)CloseHandle(k);
    return ok;
}
__declspec(dllexport) DWORD WINAPI av_native_tls_install(LPVOID ignored) {
    (void)ignored;if(!paths()){close_credentials();return 24;}close_credentials();
    AvTlsMemoryBinding b;ZeroMemory(&b,sizeof(b));b.source=fixture;
    return av_native_tls_install_provider(&b);
}
