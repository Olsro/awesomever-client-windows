#include <windows.h>
#include <stdio.h>
int main(void) {
    HMODULE dll=LoadLibraryW(L"awesomever_native_tls.dll");DWORD (WINAPI *install)(LPVOID);DWORD status;
    if(!dll)return 1;
    install=(DWORD (WINAPI *)(LPVOID))(uintptr_t)GetProcAddress(dll,"av_native_tls_install");
    if(!install)return 2;
    status=install(NULL);
    printf("{\"unknownImageRefused\":%s,\"status\":%lu,\"gameLaunched\":false}\n",status==21?"true":"false",(unsigned long)status);
    FreeLibrary(dll);return status==21?0:3;
}
