/* AwesomEver module: holds the first live-content manifest until sign-in has completed, instead of dropping it before the connection is ready.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710 cloud pump: keep the first Manifest.dat in its native queue
 * until asynchronous authentication is ready. No pointer retention, worker,
 * timer, Steam IPC or blocking callback. Native cancellation owns its lifetime.
 * All subsequent attempts, TLS checks and live cache/hash parsing stay native. */
#include "live_manifest.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
__declspec(dllexport) volatile LONG av_live_manifest_status[4]={1};
static volatile LONG admission;
static uintptr_t resume_send __attribute__((used)),resume_next __attribute__((used));
static const unsigned char send_guard[]={
    0x0f,0x2f,0xc8,0xf3,0x0f,0x11,0x86,0xac,0,0,0,0x0f,0x82,0x7e,1,0,0,
    0xff,0x86,0xa8,0,0,0,0x8d,0x47,0x14,0x8d,0x4e,0x6c,0xc7,0x86,0xb0,0,0,0,1,0,0,0,0x3b
};
static const unsigned char next_guard[]={
    0xf3,0x0f,0x10,0x4d,0xd0,0x8b,0x47,0x78,0x43,0x2b,0x47,0x74,
    0xc1,0xf8,2,0x89,0x5d,0xd4,0x3b,0xd8,0x0f,0x82,0x27,0xfe
};
void av_live_manifest_admission(int ready){InterlockedExchange(&admission,ready!=0);}
/* ESI is the native request. Its first member is an MSVC small string;
 * Manifest.dat is exactly 12 bytes, stored inline with capacity 15. Preserve
 * every register, the stack, SIMD state and flags (except the displaced INC).
 * This gate is before attempt count/state changes and worker creation. */
static void __attribute__((naked,used)) manifest_gate(void){
    __asm__ __volatile__(
        "pushfl\n\t"
        "cmpl $13,0xb8(%esi)\n\tjne 1f\n\t"
        "cmpl $0,0xa8(%esi)\n\tjne 1f\n\t"
        "cmpl $12,0x10(%esi)\n\tjne 1f\n\t"
        "cmpl $15,0x14(%esi)\n\tjne 1f\n\t"
        "cmpl $0x696e614d,(%esi)\n\tjne 1f\n\t"
        "cmpl $0x74736566,4(%esi)\n\tjne 1f\n\t"
        "cmpl $0x7461642e,8(%esi)\n\tjne 1f\n\t"
        "cmpb $0,12(%esi)\n\tjne 1f\n\t"
        "cmpl $0,_admission\n\tjne 2f\n\t"
        "lock incl _av_live_manifest_status+8\n\t"
        "popfl\n\tjmp *_resume_next\n\t"
        "2: lock incl _av_live_manifest_status+12\n\t"
        "1: popfl\n\tincl 0xa8(%esi)\n\tjmp *_resume_send\n\t"
    );
}
int av_live_manifest_install(uintptr_t image){
    unsigned char *site=(unsigned char *)(image+0x30aa51);
    if(resume_send||memcmp((void *)(image+0x30aa40),send_guard,sizeof(send_guard))||
       memcmp((void *)(image+0x30abcf),next_guard,sizeof(next_guard)))return 0;
    DWORD old,restored;unsigned char patch[6]={0xe9,0,0,0,0,0x90};
    uint32_t rel=(uint32_t)(uintptr_t)manifest_gate-(uint32_t)(uintptr_t)site-5;
    memcpy(patch+1,&rel,4);
    if(!VirtualProtect(site,6,PAGE_EXECUTE_READWRITE,&old))return 0;
    resume_send=image+0x30aa57;resume_next=image+0x30abcf;
    memcpy(site,patch,sizeof(patch));
    if(!FlushInstructionCache(GetCurrentProcess(),site,6)||!VirtualProtect(site,6,old,&restored)){
        TerminateProcess(GetCurrentProcess(),103);ExitProcess(103);
    }
    InterlockedExchange(&av_live_manifest_status[1],1);return 1;
}
