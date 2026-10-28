/* Ordinary CRT-started host: its entry must execute after the native probe. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
static volatile LONG sentinel=0x123456;
static char writable[32]="original host data";
int main(void) {
    wchar_t result[16];
    if(GetEnvironmentVariableW(L"AWESOMEVER_EMBEDDED_FIXTURE",result,16)!=6||
       wcscmp(result,L"passed")||sentinel!=0x123456||strcmp(writable,"original host data"))ExitProcess(109);
    writable[0]='O';sentinel++;
    printf("Host relocated: %s\n",(uintptr_t)GetModuleHandleW(NULL)!=0x400000u?"yes":"no");
    puts("PASS embedded PE: native crypto workers before original CRT entry, imports, data and exit registration");
    return 0;
}
