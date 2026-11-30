/* AwesomEver module: makes localized 'All' chat messages show as 'All' in replays instead of 'Team'.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710 replay viewer: Chatlog.info stores localized chatTarget text,
 * but ReplayChatDock recognizes only English "All" and otherwise uses Team.
 * Redirect only its All comparison, preserving entries, checksum, visibility,
 * native formatting and the separate Game/Team paths. Labels below come from
 * the manifest-verified Localization.settings (all nine shipped languages). */
#include "replay_chat_target.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
_Static_assert(sizeof(WCHAR)==2,"Owned UTF-16 strings");
static const WCHAR *const all_targets[]={
    L"All",L"Allemaal",L"Alle",L"Tous",L"Todos",L"Tutti",
    L"\u041e\u0431\u0449\u0438\u0439 \u0447\u0430\u0442",L"\u5168\u90e8"
};
static unsigned fold(unsigned c){return c>='a'&&c<='z'?c-32:c;}
static int equal_target(const WCHAR *a,const WCHAR *b){
    if(!a||!b)return 0;
    for(unsigned i=0;i<64;i++){
        unsigned x=fold(a[i]),y=fold(b[i]);
        if(x!=y)return 0;
        if(!x)return 1;
    }
    return 0;
}
/* The specialized native comparison leaves SIMD registers untouched. Keep
 * that ABI even when the surrounding replay tick has live XMM values. */
__declspec(dllexport) __attribute__((target("no-sse,no-sse2"),fastcall,noinline))
unsigned char av_replay_chat_target_is_all(const WCHAR *value,const WCHAR *expected){
    if(equal_target(value,expected))return 1;
    for(unsigned i=0;i<sizeof(all_targets)/sizeof(all_targets[0]);i++)
        if(equal_target(value,all_targets[i]))return 1;
    return 0;
}
static const unsigned char target_guard[]={
    0xba,0xb0,0xb2,0xf6,0x00,0x8b,0xce,0xe8,0x01,0xcc,0xd9,0xff,
    0x8b,0x4d,0x0c,0x33,0xd2,0x84,0xc0,0x0f,0x45,0xca
};
__declspec(dllexport) volatile LONG av_replay_chat_target_status[2]={1};
int av_replay_chat_target_install(uintptr_t image){
    unsigned char *block=(unsigned char *)(image+0x3bb783),expected[sizeof(target_guard)];
    uint32_t old_all=(uint32_t)(image+0xb6b2b0);
    memcpy(expected,target_guard,sizeof(expected));memcpy(expected+1,&old_all,4);
    if(av_replay_chat_target_status[1]||memcmp(block,expected,sizeof(expected))||
       memcmp((void *)(uintptr_t)old_all,L"All",8))return 0;
    unsigned char *operand=block+8;
    uint32_t displacement=(uint32_t)(uintptr_t)av_replay_chat_target_is_all-(uint32_t)(uintptr_t)(block+12);
    DWORD protection,restored;
    if(!VirtualProtect(operand,4,PAGE_EXECUTE_READWRITE,&protection))return 0;
    memcpy(operand,&displacement,4);
    if(!FlushInstructionCache(GetCurrentProcess(),operand,4)||
       !VirtualProtect(operand,4,protection,&restored)){
        TerminateProcess(GetCurrentProcess(),104);ExitProcess(104);
    }
    InterlockedExchange(&av_replay_chat_target_status[1],1);return 1;
}
