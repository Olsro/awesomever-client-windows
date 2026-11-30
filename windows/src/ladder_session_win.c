/* AwesomEver module: stores the ranking settings encrypted for the current Windows user, refusing anything tampered with.
 */
#include "ladder_session.h"
#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <string.h>
/* Configuration is DPAPI CurrentUser ciphertext, in this module's protected
 * directory. Refuse reparse points, permissive ACLs, inherited file ACLs and
 * owners other than the ordinary desktop account. Never emit configuration. */
#include "ladder_private_file.h"
int av_ladder_session_load(AvLadderSession *out) {
    HMODULE module=NULL;wchar_t path[MAX_PATH],*last;HANDLE file=INVALID_HANDLE_VALUE,folder=INVALID_HANDLE_VALUE;
    BYTE encrypted[AV_SESSION_BYTES+1024];DWORD size,read;BY_HANDLE_FILE_INFORMATION info;
    DATA_BLOB input={0,NULL},plain={0,NULL};int ok=0;
    if(!out) return 0;
    SecureZeroMemory(out,sizeof(*out));
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (LPCWSTR)(uintptr_t)av_ladder_session_load,&module)) goto done;
    size=GetModuleFileNameW(module,path,MAX_PATH);if(!size || size>=MAX_PATH) goto done;
    last=wcsrchr(path,L'\\');if(!last || last-path>MAX_PATH-32) goto done;
    *last=0;
    folder=CreateFileW(path,READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(folder==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(folder,&info) ||
       (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) || !av_ladder_private_file(folder)) goto done;
    wcscpy(last,L"\\session.dpapi");
    file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(file==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file,&info) ||
       (info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) ||
       info.nFileSizeHigh || !info.nFileSizeLow || info.nFileSizeLow>sizeof(encrypted) || !av_ladder_private_file(file) ||
       !ReadFile(file,encrypted,info.nFileSizeLow,&read,NULL) || read!=info.nFileSizeLow) goto done;
    input.cbData=read;input.pbData=encrypted;
    if(!CryptUnprotectData(&input,NULL,NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,&plain)) goto done;
    ok=av_ladder_session_parse(out,plain.pbData,plain.cbData);
done:
    if(plain.pbData) {SecureZeroMemory(plain.pbData,plain.cbData);LocalFree(plain.pbData);}
    SecureZeroMemory(encrypted,sizeof(encrypted));
    if(file!=INVALID_HANDLE_VALUE) CloseHandle(file);
    if(folder!=INVALID_HANDLE_VALUE) CloseHandle(folder);
    return ok;
}
