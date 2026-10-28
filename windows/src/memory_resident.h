#ifndef AV_MEMORY_RESIDENT_H
#define AV_MEMORY_RESIDENT_H
#include <windows.h>
#include <psapi.h>
#include <stdint.h>

#define AV_RESIDENT_PAGES 16u
/* Readable, and writable when requested, without guard or no-access bits. */
static inline int av_page_accessible(DWORD protection,int write) {
    DWORD p=protection&0xff;
    if(protection&(PAGE_GUARD|PAGE_NOACCESS)) return 0;
    if(p!=PAGE_READONLY && p!=PAGE_READWRITE && p!=PAGE_WRITECOPY &&
       p!=PAGE_EXECUTE_READ && p!=PAGE_EXECUTE_READWRITE && p!=PAGE_EXECUTE_WRITECOPY) return 0;
    return !write || p==PAGE_READWRITE || p==PAGE_WRITECOPY ||
        p==PAGE_EXECUTE_READWRITE || p==PAGE_EXECUTE_WRITECOPY;
}
/* VirtualQuery also measures the whole run of pages that share attributes.
 * In the game's 30-50 MB heap regions one call takes 0.1-0.5 ms (1.5 ms for
 * 256 MB), and the Ladder hooks check game objects every frame and every
 * native ticket at each league refresh. The working set query answers for
 * the requested pages only, in under a microsecond. Returns 1 only when
 * every page of [start,end) is resident and accessible; callers decide any
 * other case with VirtualQuery, so the accepted memory is unchanged. A guard
 * page is never resident, and neither query touches it. */
static inline int av_pages_resident(uintptr_t start,uintptr_t end,int write) {
    PSAPI_WORKING_SET_EX_INFORMATION pages[AV_RESIDENT_PAGES];
    uintptr_t first,count;unsigned i;
    if(start<0x10000 || end<=start) return 0;
    first=start>>12;count=((end-1)>>12)-first+1;
    if(count>AV_RESIDENT_PAGES) return 0;
    for(i=0;i<count;i++) pages[i].VirtualAddress=(void *)((first+i)<<12);
    if(!K32QueryWorkingSetEx(GetCurrentProcess(),pages,(DWORD)(count*sizeof(pages[0])))) return 0;
    for(i=0;i<count;i++)
        if(!pages[i].VirtualAttributes.Valid || !av_page_accessible(pages[i].VirtualAttributes.Win32Protection,write)) return 0;
    return 1;
}
#endif
