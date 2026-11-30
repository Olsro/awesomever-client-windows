/* AwesomEver module: creates and clears the small identifiers the ranking uses; they are wiped immediately after use.
 */
#include "ladder_identity.h"
#include <string.h>
void av_ladder_identity_clear(uint8_t *bytes,size_t size) {
    volatile uint8_t *p=bytes;if(p)while(size--)*p++=0;
}
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include "ladder_private_file.h"
int av_ladder_identity_load(const char *name,uint8_t *bytes,size_t *size) {
    wchar_t path[MAX_PATH],*last;HANDLE file=INVALID_HANDLE_VALUE,folder=INVALID_HANDLE_VALUE;
    uint8_t encrypted[AV_LADDER_IDENTITY_BYTES+1024];DWORD read;BY_HANDLE_FILE_INFORMATION info;
    DATA_BLOB input={0,NULL},plain={0,NULL};int ok=0;
    if(size)*size=0;
    if(!bytes||!size)return 0;
    av_ladder_identity_clear(bytes,AV_LADDER_IDENTITY_BYTES);
    if(!name||strlen(name)>4095||!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,name,-1,path,MAX_PATH)||
       !((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z'))||path[1]!=L':'||path[2]!=L'\\')goto done;
    last=wcsrchr(path,L'\\');if(!last||!last[1]||wcschr(path+2,L':'))goto done;
    *last=0;
    folder=CreateFileW(path,READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(folder==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(folder,&info)||
       (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||!av_ladder_private_file(folder))goto done;
    *last=L'\\';
    file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(file==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(file,&info)||
       (info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||info.nFileSizeHigh||
       !info.nFileSizeLow||info.nFileSizeLow>sizeof(encrypted)||!av_ladder_private_file(file)||
       !ReadFile(file,encrypted,info.nFileSizeLow,&read,NULL)||read!=info.nFileSizeLow)goto done;
    input.cbData=read;input.pbData=encrypted;
    if(!CryptUnprotectData(&input,NULL,NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,&plain)||
       !plain.cbData||plain.cbData>AV_LADDER_IDENTITY_BYTES)goto done;
    memcpy(bytes,plain.pbData,plain.cbData);*size=plain.cbData;ok=1;
done:
    if(plain.pbData){SecureZeroMemory(plain.pbData,plain.cbData);LocalFree(plain.pbData);}
    SecureZeroMemory(encrypted,sizeof(encrypted));
    if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
    if(folder!=INVALID_HANDLE_VALUE)CloseHandle(folder);
    return ok;
}
#else
int av_ladder_identity_load(const char *path,uint8_t *bytes,size_t *size) {
    (void)path;if(size)*size=0;av_ladder_identity_clear(bytes,AV_LADDER_IDENTITY_BYTES);return 0;
}
#endif
