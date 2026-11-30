/* AwesomEver module: lets the server display announcements in the game's own chat, using the game's own rendering.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710 only, installed before original entry. Retarget two call sites:
 * operation-6 dispatch scopes the author to its synchronous callbacks, and the
 * announcement UI constructs that author using the game's own wstring allocator.
 * Existing message rendering and destruction retain their original ownership. */
#include "system_announcement.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
static DWORD author_slot=TLS_OUT_OF_INDEXES;
static void (__attribute__((thiscall)) *dispatch_original)(void *,const void *);
static void *(__attribute__((thiscall)) *construct_wide)(void *,const wchar_t *);
__attribute__((noinline,used)) void av_announcement_dispatch(void *receiver,const void *message,const unsigned char *frame) {
    wchar_t wide[65];const wchar_t *author=L"AwesomEver";
    size_t size=32+(size_t)(frame[24]|((unsigned)frame[25]<<8))+(size_t)(frame[26]|((unsigned)frame[27]<<8));
    const char *name=av_announcement_author(frame,size);
    if(name&&MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,name,-1,wide,65)>0)author=wide;
    void *previous=TlsGetValue(author_slot);
    if(!TlsSetValue(author_slot,(void *)author)){TerminateProcess(GetCurrentProcess(),95);ExitProcess(95);}
    dispatch_original(receiver,message);
    if(!TlsSetValue(author_slot,previous)){TerminateProcess(GetCurrentProcess(),95);ExitProcess(95);}
}
static __attribute__((naked)) void dispatch_scope(void) {
    __asm__ volatile("push %edi\n\tpush 8(%esp)\n\tpush %ecx\n\tcall _av_announcement_dispatch\n\tadd $12,%esp\n\tret $4");
}
static void *__attribute__((fastcall)) author_label(void *locale,void *unused,void *output,void *key,int flags) {
    (void)locale;(void)unused;(void)key;(void)flags;
    const wchar_t *author=(const wchar_t *)TlsGetValue(author_slot);
    return construct_wide(output,author?author:L"AwesomEver");
}
static int retarget(unsigned char *call,uintptr_t target) {
    DWORD protection,restored;uint32_t relative=(uint32_t)target-(uint32_t)(uintptr_t)call-5;
    if(!VirtualProtect(call,5,PAGE_EXECUTE_READWRITE,&protection))return 0;
    memcpy(call+1,&relative,4);
    if(!FlushInstructionCache(GetCurrentProcess(),call,5)||!VirtualProtect(call,5,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),95);ExitProcess(95);
    }
    return 1;
}
int av_system_announcement_install(uintptr_t image) {
    static const unsigned char dispatch[]={0x8b,0x4b,0x04,0x50,0x8b,0x49,0x5c,0xe8,0x90,0xe8,0xff,0xff};
    static const unsigned char label[]={0x6a,0x00,0x8d,0x4d,0xd8,0x51,0x8d,0x4d,0xc0,0x51,0x8b,0xc8,0xe8,0x52,0xf8,0x1d,0x00};
    if(author_slot!=TLS_OUT_OF_INDEXES||memcmp((void *)(image+0x31e3a4),dispatch,sizeof(dispatch))||
       memcmp((void *)(image+0x35fe5d),label,sizeof(label)))return 0;
    author_slot=TlsAlloc();if(author_slot==TLS_OUT_OF_INDEXES)return 0;
    dispatch_original=(void (__attribute__((thiscall)) *)(void *,const void *))(image+0x31cc40);
    construct_wide=(void *(__attribute__((thiscall)) *)(void *,const wchar_t *))(image+0x6a9f0);
    if(!retarget((unsigned char *)(image+0x31e3ab),(uintptr_t)dispatch_scope)||
       !retarget((unsigned char *)(image+0x35fe69),(uintptr_t)author_label)) {
        TerminateProcess(GetCurrentProcess(),95);ExitProcess(95);
    }
    return 1;
}
