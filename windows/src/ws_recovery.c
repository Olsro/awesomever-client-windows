/* AwesomEver module: the game abandons a lost connection after 30 seconds; this stretches it to 5 minutes so a short internet drop does not end your match.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* The owned 3280710 client's disconnected-WebSocket timeout, confirmed in r15.
 * Retarget this one movss operand, never the shared 30-second constant. */
#include "ws_recovery.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error This adapter requires the owned Windows x86 client.
#endif
static const float recovery_seconds=AV_WS_RECOVERY_SECONDS;
static const unsigned char timeout_function[]={
    0x53,0x8b,0xd9,0x83,0x7b,0x58,0x01,0x75,0x3a,0xf3,0x0f,0x10,0x43,0x54,
    0xf3,0x0f,0x10,0x15,0,0,0,0,0x0f,0x2f,0xc2,0x76,0x28,0x0f,0x2f,0xd1,
    0x72,0x23,0x56,0x57,0x8b,0x7b,0x70,0x33,0xf6,0x2b,0x7b,0x6c,0xc1,0xff,
    0x02,0x85,0xff,0x74,0x10,0x8b,0x43,0x6c,0x8b,0x0c,0xb0,0x8b,0x01,0xff,
    0x50,0x0c,0x46,0x3b,0xf7,0x72,0xf0,0x5f,0x5e,0x5b,0xc3
};
int av_ws_recovery_install(uintptr_t image) {
    unsigned char expected[sizeof(timeout_function)];
    unsigned char *function=(unsigned char *)(image+AV_WS_TIMEOUT_RVA);
    unsigned char *operand=function+AV_WS_TIMEOUT_OPERAND_OFFSET;
    uint32_t original=(uint32_t)(image+AV_WS_ORIGINAL_THRESHOLD_RVA);
    uint32_t replacement=(uint32_t)(uintptr_t)&recovery_seconds;
    const float original_seconds=30.0f;DWORD protection,restored;
    /* Caller already verifies the complete disk image and suspended startup.
     * Compare the complete routine as loaded, including its relocated operand. */
    memcpy(expected,timeout_function,sizeof(expected));
    memcpy(expected+AV_WS_TIMEOUT_OPERAND_OFFSET,&original,4);
    if(memcmp(function,expected,sizeof(expected)) ||
       memcmp((const void *)(uintptr_t)original,&original_seconds,4))return 0;
    if(!VirtualProtect(operand,4,PAGE_EXECUTE_READWRITE,&protection))return 0;
    memcpy(operand,&replacement,4);
    /* Never let the game start with an incomplete install or writable code. */
    if(!FlushInstructionCache(GetCurrentProcess(),operand,4) ||
       !VirtualProtect(operand,4,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),73);ExitProcess(73);
    }
    return 1;
}
