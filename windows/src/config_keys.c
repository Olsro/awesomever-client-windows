/* AwesomEver module: fixes one launcher setting ('advancedEffects') that the game compares with the wrong letter case.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* The owned launcher-config reader lowercases keys, but compares this one
 * against "advancedEffects" using memcmp. Redirect only that comparison to
 * its lowercase spelling; keep the shared UI/serialization name unchanged. */
#include "config_keys.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
static const char normalized_key[]="advancedeffects";
static const unsigned char config_key_guard[]={
    0x68,0x84,0x0f,0xf5,0x00,0x51,0xe8,0x90,0x9e,0xe5,0xff,0x83,0xc4,
    0x0c,0x85,0xc0,0x75,0x1a,0x83,0xfe,0x0f,0x72,0x15,0x77,0x13,0x8b,
    0x95,0x4c,0xfe,0xff,0xff,0x8d,0x4d,0xd8,0xe8,0xc4,0x15,0x00,0x00,
};
static int installed;
int av_config_keys_install(uintptr_t image){
    unsigned char *site=(unsigned char *)(image+0x1f52a5);
    unsigned char expected[sizeof(config_key_guard)];
    uint32_t old_key=(uint32_t)(image+0xb50f84);
    uint32_t new_key=(uint32_t)(uintptr_t)normalized_key;
    memcpy(expected,config_key_guard,sizeof(expected));
    memcpy(expected+1,&old_key,sizeof(old_key));
    if(installed || memcmp(site,expected,sizeof(expected)) ||
       memcmp((const void *)(image+0xb50f84),"advancedEffects",16))return 0;
    DWORD old,restored;
    if(!VirtualProtect(site+1,4,PAGE_EXECUTE_READWRITE,&old))return 0;
    memcpy(site+1,&new_key,sizeof(new_key));
    if(!FlushInstructionCache(GetCurrentProcess(),site+1,4) ||
       !VirtualProtect(site+1,4,old,&restored)){
        TerminateProcess(GetCurrentProcess(),102);ExitProcess(102);
    }
    installed=1;return 1;
}
