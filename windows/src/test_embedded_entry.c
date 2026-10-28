/* Disposable Windows loader fixture only; never authenticates with Steam. */
#include "native_identity.h"
#include "native_auth_transport.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static volatile LONG entered;
static void exit_notice(void) {
    static const char text[]="PASS embedded exit callback\r\n";DWORD written=0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),text,sizeof(text)-1,&written,NULL);
}
static DWORD WINAPI crypto_worker(LPVOID unused) {
    (void)unused;char csr[AV_NATIVE_PEM_CAPACITY],formatted[64];int ok=0;
    AvNativeIdentity *identity=av_identity_new();
    if(identity&&av_identity_csr(identity,csr,sizeof(csr))&&
       strstr(csr,"-----BEGIN CERTIFICATE REQUEST-----")) {
        snprintf(formatted,sizeof(formatted),"%.3f",1.25);
        ok=!strcmp(formatted,"1.250");
    }
    SecureZeroMemory(csr,sizeof(csr));av_identity_free(identity);
    av_auth_transport_thread_stop();return ok?0:101;
}
__declspec(dllexport) DWORD WINAPI av_embedded_probe(LPVOID argument) {
    HMODULE module=NULL;MEMORY_BASIC_INFORMATION info;
    if(argument||InterlockedIncrement(&entered)!=1)return 102;
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCWSTR)(uintptr_t)av_embedded_probe,&module)||module!=GetModuleHandleW(NULL))return 110;
    if(!VirtualQuery((const void *)(uintptr_t)av_embedded_probe,&info,sizeof(info))||info.Protect!=PAGE_EXECUTE_READ)return 111;
    if(!VirtualQuery((const void *)&entered,&info,sizeof(info))||info.Protect!=PAGE_READWRITE)return 112;
    if(!av_auth_transport_start())return 103;
    for(unsigned i=0;i<3;i++) {
        HANDLE thread=CreateThread(NULL,0,crypto_worker,NULL,0,NULL);DWORD code=104;
        if(!thread)return 105;
        if(WaitForSingleObject(thread,30000)!=WAIT_OBJECT_0)return 106;
        if(!GetExitCodeThread(thread,&code))return 107;
        CloseHandle(thread);if(code)return code;
    }
    av_auth_transport_thread_stop();av_auth_transport_stop();
    if(atexit(exit_notice))return 113;
    return SetEnvironmentVariableW(L"AWESOMEVER_EMBEDDED_FIXTURE",L"passed")?0:108;
}

__declspec(dllexport) DWORD WINAPI av_embedded_fail(LPVOID argument) {(void)argument;return 77;}
