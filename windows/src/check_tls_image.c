/* Read-only Windows check of the exact production guard, never launches a game. */
#include "tls_image_guard.h"
#include <stdio.h>
#include <wchar.h>
int wmain(int argc,WCHAR **argv) {
    char expected[65];HANDLE file,writer;
    if(argc!=3||wcslen(argv[2])!=64)return 2;
    for(unsigned i=0;i<64;i++) {if(argv[2][i]>127)return 2;expected[i]=(char)argv[2][i];}
    expected[64]=0;
    file=av_tls_verified_game(argv[1],expected);
    if(file==INVALID_HANDLE_VALUE) {puts("{\"accepted\":false}");return 1;}
    writer=CreateFileW(argv[1],GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(writer!=INVALID_HANDLE_VALUE) {CloseHandle(writer);CloseHandle(file);return 3;}
    CloseHandle(file);puts("{\"accepted\":true,\"writeLockVerified\":true}");return 0;
}
