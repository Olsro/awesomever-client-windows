/* AwesomEver module: prevents a startup crash that happens when the game migrates your party while the game is still loading.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* The loading loop pumps party updates while FrameHandler is constructing.
 * Migrating a retained party then calls FrameHandler::instance recursively.
 * Keep the original per-frame readiness predicate, but only invoke it after
 * the completed singleton has been published. No room data is discarded. */
#include "startup_migration.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
static uintptr_t frame_slot __attribute__((used)),predicate __attribute__((used));
static int installed;
__declspec(dllexport) volatile LONG av_startup_migration_status[2]={1};
static __attribute__((naked,used)) void ready(void){
    /* Tail-call preserves every original input, including SIMD registers and
     * flags. The not-ready path changes only AL, the native Boolean result. */
    __asm__ volatile("pushfl\n\tpush %eax\n\tmov _frame_slot,%eax\n\tcmpl $0,(%eax)\n\tje 1f\n\tpop %eax\n\tpopfl\n\tjmp *_predicate\n1:\n\tincl _av_startup_migration_status+4\n\tpop %eax\n\tpopfl\n\tmov $0,%al\n\tret");
}
static const unsigned char expected[]={0xe8,0x91,0xfe,0xff,0xff,0x84,0xc0,0x0f,0x84,0xb2,0,0,0};
int av_startup_migration_install(uintptr_t image){
    unsigned char *site=(unsigned char *)(image+0x315eca),patch[5]={0xe8};
    if(installed||memcmp(site,expected,sizeof(expected)))return 0;
    uint32_t relative=(uint32_t)(uintptr_t)ready-(uint32_t)(uintptr_t)site-5;memcpy(patch+1,&relative,4);
    DWORD old,restored;if(!VirtualProtect(site,5,PAGE_EXECUTE_READWRITE,&old))return 0;
    frame_slot=image+0xccf800;predicate=image+0x315d60;memcpy(site,patch,5);
    if(!FlushInstructionCache(GetCurrentProcess(),site,5)||!VirtualProtect(site,5,old,&restored)){
        TerminateProcess(GetCurrentProcess(),101);ExitProcess(101);
    }
    installed=1;return 1;
}
