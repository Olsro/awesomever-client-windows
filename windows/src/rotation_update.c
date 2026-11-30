/* AwesomEver module: stops the game from rebuilding the entire metagame when the server sends a rotation that did not actually change.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710: repeated type-16 snapshots currently rebuild the entire
 * metagame and all character lists. Compare the parsed rotation with the live
 * profile at its application site. No retained cache: reconnects, full profile
 * replacement, expiry and real changes always use the current profile state.
 * This call site runs only after dataApplied and successful XML parsing. */
#include "rotation_update.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
#define CALL_SITE 0xf22ddu
#define APPLY_RVA 0x17e270u
#define UNLOCK_BYTES 0x84u
static void (__attribute__((thiscall)) *apply_original)(void *,const uint32_t *);
__declspec(dllexport) volatile LONG av_rotation_update_status[4]={1};
static uint32_t word(const void *p){uint32_t n;memcpy(&n,p,4);return n;}
static int same_name(const unsigned char *a,const unsigned char *b) {
    uint32_t length=word(a+16),acap=word(a+20),bcap=word(b+20);
    if(length!=word(b+16)||length>512||acap<length||bcap<length)return 0;
    const char *at=acap>15?(const char *)(uintptr_t)word(a):(const char *)a;
    const char *bt=bcap>15?(const char *)(uintptr_t)word(b):(const char *)b;
    if(!at||!bt)return 0;
    return !memcmp(at,bt,length)&&!at[length]&&!bt[length];
}
static int same_rotation(const uint32_t *a,const uint32_t *b) {
    if(a[0]>a[1]||a[1]>a[2]||b[0]>b[1]||b[1]>b[2])return 0;
    uint32_t bytes=a[1]-a[0];
    if(bytes!=b[1]-b[0]||bytes%UNLOCK_BYTES||bytes>34*UNLOCK_BYTES)return 0;
    if(bytes&&(!a[0]||!b[0]))return 0;
    for(uint32_t i=0;i<bytes;i+=UNLOCK_BYTES) {
        const unsigned char *x=(const unsigned char *)(uintptr_t)a[0]+i;
        const unsigned char *y=(const unsigned char *)(uintptr_t)b[0]+i;
        /* Exactly the six fields read by Unlock XML reader 0054c8f0.
         * Exclude vtables, allocation capacities and derived ownership flags. */
        if(word(x+0x18)!=word(y+0x18)||word(x+0x34)!=word(y+0x34)||
           word(x+0x38)!=word(y+0x38)||x[0x40]!=y[0x40]||
           word(x+0x44)!=word(y+0x44)||!same_name(x+0x1c,y+0x1c))return 0;
    }
    return 1;
}
static void __attribute__((thiscall)) apply_rotation(void *profile,const uint32_t *incoming) {
    if(same_rotation((const uint32_t *)((const unsigned char *)profile+0x150),incoming)) {
        InterlockedIncrement(&av_rotation_update_status[1]);return;
    }
    InterlockedIncrement(&av_rotation_update_status[2]);apply_original(profile,incoming);
}
int av_rotation_update_install(uintptr_t image) {
    static const unsigned char site[]={0x8b,0x4e,0x1c,0x8d,0x45,0xc8,0x50,0xe8,0x8e,0xbf,0x08,0x00,0xc7,0x45,0xfc,0xff};
    static const unsigned char entry[]={0x55,0x8b,0xec,0x83,0xec,0x08,0x8b,0xc1,0x53,0x56,0x8b,0xb0,0x50,0x01};
    if(apply_original||memcmp((void *)(image+CALL_SITE-7),site,sizeof(site))||
       memcmp((void *)(image+APPLY_RVA),entry,sizeof(entry)))return 0;
    DWORD protection,restored;unsigned char call[5]={0xe8};
    uint32_t rel=(uint32_t)(uintptr_t)apply_rotation-(uint32_t)(image+CALL_SITE)-5;memcpy(call+1,&rel,4);
    if(!VirtualProtect((void *)(image+CALL_SITE),5,PAGE_EXECUTE_READWRITE,&protection))return 0;
    apply_original=(void (__attribute__((thiscall)) *)(void *,const uint32_t *))(image+APPLY_RVA);
    memcpy((void *)(image+CALL_SITE),call,5);
    if(!FlushInstructionCache(GetCurrentProcess(),(void *)(image+CALL_SITE),5)||
       !VirtualProtect((void *)(image+CALL_SITE),5,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),98);ExitProcess(98);
    }
    InterlockedExchange(&av_rotation_update_status[3],1);return 1;
}
