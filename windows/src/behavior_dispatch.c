/* AwesomEver module: speeds up the creation of game objects by skipping 109 name comparisons for each one; unknown names keep the complete original path.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710: avoid walking the behavior factory's 109 case-insensitive
 * name comparisons for every newly constructed node. Only dispatch changes:
 * the selected original comparison, allocation and constructor still run.
 * Unknown names take the complete original path. No object/state is cached. */
#include "behavior_dispatch.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
typedef struct {uint32_t hash,site,name;const char *text;} Branch;
static const Branch branches[]={
#include "behavior_dispatch_table.inc"
};
#define BRANCH_COUNT (sizeof(branches)/sizeof(branches[0]))
#define FIRST_SITE 0x6834d9u
#define FIRST_NAME 0xba5670u
#define COMPARE_RVA 0x52f40u
#define GATED_SITE 0x685025u
static const unsigned char factory_guard[]={0x83,0x7f,0x08,0x00,0x0f,0x84,0xf6,0x05,0x00,0x00};
static uintptr_t image_base;
/* Referenced by the register-preserving assembly fallback. */
static uintptr_t first_name __attribute__((used)),first_call __attribute__((used));
__declspec(dllexport) volatile LONG av_behavior_dispatch_status[4]={1};
static unsigned char fold(unsigned char c){return c>='a'&&c<='z'?(unsigned char)(c-32):c;}
static int equal(const char *a,const char *b) {
    while(*a&&fold((unsigned char)*a)==fold((unsigned char)*b)){a++;b++;}
    return fold((unsigned char)*a)==fold((unsigned char)*b);
}
static __attribute__((naked)) void original(void) {
    __asm__ volatile("mov _first_name,%edx\n\tjmp *_first_call");
}
__attribute__((noinline,used)) static uintptr_t route(const char *name,const uint32_t *factory) {
    uint32_t hash=2166136261u;unsigned n=0;
    while(n<128&&name[n]){hash=(hash^fold((unsigned char)name[n]))*16777619u;n++;}
    if(n<128) {
        size_t low=0,high=BRANCH_COUNT;
        while(low<high){size_t mid=low+(high-low)/2;if(branches[mid].hash<hash)low=mid+1;else high=mid;}
        for(;low<BRANCH_COUNT&&branches[low].hash==hash;low++)if(equal(name,branches[low].text)) {
            /* The final 18 character-specific types require factory+8.
             * Preserve the original rejection path when it is unavailable. */
            if(branches[low].site>=GATED_SITE&&!factory[2])break;
            InterlockedIncrement(&av_behavior_dispatch_status[1]);
            return branches[low].site==FIRST_SITE?(uintptr_t)original:image_base+branches[low].site;
        }
    }
    InterlockedIncrement(&av_behavior_dispatch_status[2]);return (uintptr_t)original;
}
static __attribute__((naked)) void dispatch(void) {
    /* The factory has already established its SEH frame and EBX/ESI/EDI.
     * Preserve all integer registers and flags. Resume at mov edx,<name>,
     * so the original comparator establishes exactly its normal outputs. */
    __asm__ volatile("push $0\n\tpushfl\n\tpushal\n\tpush (%esp)\n\tpush 28(%esp)\n\tcall _route\n\tadd $8,%esp\n\tmov %eax,36(%esp)\n\tpopal\n\tpopfl\n\tret");
}
static void expected(const Branch *b,uintptr_t image,unsigned char code[12]) {
    uint32_t name=(uint32_t)(image+b->name),rel=COMPARE_RVA-b->site-10;
    code[0]=0xba;memcpy(code+1,&name,4);code[5]=0xe8;memcpy(code+6,&rel,4);code[10]=0x84;code[11]=0xc0;
}
int av_behavior_dispatch_install(uintptr_t image) {
    if(image_base)return 0;
    if(memcmp((const void *)(image+0x68500f),factory_guard,sizeof(factory_guard)))return 0;
    for(size_t i=0;i<BRANCH_COUNT;i++) {
        unsigned char code[12];expected(branches+i,image,code);
        if(memcmp((const void *)(image+branches[i].site),code,sizeof(code))||
           memcmp((const void *)(image+branches[i].name),branches[i].text,strlen(branches[i].text)+1))return 0;
    }
    DWORD protection,restored;unsigned char jump[5]={0xe9};
    uint32_t rel=(uint32_t)(uintptr_t)dispatch-(uint32_t)(image+FIRST_SITE)-5;memcpy(jump+1,&rel,4);
    if(!VirtualProtect((void *)(image+FIRST_SITE),5,PAGE_EXECUTE_READWRITE,&protection))return 0;
    first_name=image+FIRST_NAME;first_call=image+FIRST_SITE+5;image_base=image;
    memcpy((void *)(image+FIRST_SITE),jump,5);
    if(!FlushInstructionCache(GetCurrentProcess(),(const void *)(image+FIRST_SITE),5)||
       !VirtualProtect((void *)(image+FIRST_SITE),5,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),97);ExitProcess(97);
    }
    InterlockedExchange(&av_behavior_dispatch_status[3],1);return 1;
}
