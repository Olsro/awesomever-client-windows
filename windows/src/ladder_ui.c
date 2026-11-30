/* AwesomEver module: patches the game's ranking UI in memory so it displays the private Ladder.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "ladder_ui.h"
#include <windows.h>
#include <string.h>

static uintptr_t owned_image;
static int owned_static_isolation;
uintptr_t av_ladder_ui_tail;
enum { PATCH_COUNT=9, PATCH_MAX=10 };
static const uint32_t offsets[PATCH_COUNT]={0x4cff80,0x39a18c,0x39a6a7,0x39acf9,
    0x39e1ca,0x39e906,0x39e910,0x39fa00,0x482880};
static const uint8_t lengths[PATCH_COUNT]={5,5,5,5,9,3,10,8,5};
static const uint8_t original[PATCH_COUNT][PATCH_MAX]={{0x55,0x8b,0xec,0x6a,0xff},
    {0x3d,0x88,0x13,0,0},{0x3d,0x88,0x13,0,0},{0x3d,0x88,0x13,0,0},
    {0x8b,0x48,0x24,0x8b,0x40,0x20,0x40,0x03,0xc1},
    {0x8b,0x41,0x24},
    {0xc7,0x85,0x54,0xff,0xff,0xff,0,0,0,0},
    {0x55,0x8b,0xec,0xe8,0x78,0x74,0xe9,0xff},
    {0x55,0x8b,0xec,0x6a,0xff}};
static uint8_t replacement[PATCH_COUNT][PATCH_MAX];
static const uint8_t no_upload[5]={0x31,0xc0,0xc2,0x10,0};
static const uint32_t lookup_offsets[4]={0x426430,0x482d26,0x426439,0x482d2d};
static const uint8_t lookup_lengths[4]={4,4,3,3};
static const uint8_t lookup_original[4][4]={{0x6a,1,0x6a,1},{0x6a,1,0x6a,2},
    {0x8b,0x40,0x58},{0x8b,0x40,0x58}};
static const uint8_t lookup_isolated[4][4]={{0x90,0x90,0x90,0x90},{0x90,0x90,0x90,0x90},
    {0x8b,0x40,0x5c},{0x8b,0x40,0x5c}};
static const uint8_t *baseline(unsigned i,int isolated) {
    return i==8 && isolated?no_upload:original[i];
}

/* The history buttons have zero-based IDs, whereas private seasons start at
 * one. Original 0079fa00 consumes two words with RET 8 and writes the mode.
 * Keep the actual archive ID instead of aliasing a history click to current. */
__declspec(dllexport) uint32_t __attribute__((stdcall))
av_ladder_ui_history_season(uint32_t button,uint32_t *mode) {
    *mode=1;return button+1;
}

/* Owned 008cff80 uses RET 0x28. Mode is EBP+0x20 and season EBP+0x24:
 * at entry those are ESP+0x1c/+0x20, and after the two saves +0x24/+0x28.
 * Keep all ten argument words, registers and flags; run the displaced prologue
 * exactly once and tail-jump into the original constructor. */
__declspec(dllexport) __attribute__((naked)) void av_ladder_ui_route(void) {
    __asm__ volatile(
        "pushfl\n\tpush %eax\n\t"
        "cmpl $1,0x24(%esp)\n\tje 1f\n\t"
        "movl $1,0x24(%esp)\n\tmovl $0,0x28(%esp)\n\t"
        "1: pop %eax\n\tpopfl\n\tpush %ebp\n\tmov %esp,%ebp\n\tpush $-1\n\t"
        "jmp *_av_ladder_ui_tail\n\t");
}
static int write_code(uintptr_t address,const uint8_t *bytes,size_t length) {
    DWORD protection,ignored;
    if(!VirtualProtect((void *)address,length,PAGE_EXECUTE_READWRITE,&protection)) return 0;
    memcpy((void *)address,bytes,length);
    /* Restore page protection even if instruction-cache publication fails. */
    int flushed=FlushInstructionCache(GetCurrentProcess(),(void *)address,length);
    /* All verified original pages are RX. A previous failed restoration
     * must never make RWX the protection we preserve on a later rollback. */
    int protected=VirtualProtect((void *)address,length,PAGE_EXECUTE_READ,&ignored);
    return flushed && protected;
}
int av_ladder_ui_restore(void) {
    unsigned i;
    if(!owned_image) return 1;
    /* Do not restore across an unrelated modification. */
    for(i=0;i<PATCH_COUNT;i++) if(memcmp((void *)(owned_image+offsets[i]),replacement[i],lengths[i]) &&
        memcmp((void *)(owned_image+offsets[i]),baseline(i,owned_static_isolation),lengths[i])) return 0;
    for(i=0;i<PATCH_COUNT;i++) if(!write_code(owned_image+offsets[i],baseline(i,owned_static_isolation),lengths[i])) return 0;
    owned_image=0;return 1;
}
int av_ladder_ui_validate(uintptr_t image,int static_isolation) {
    unsigned i;MEMORY_BASIC_INFORMATION region;
    if(static_isolation!=0 && static_isolation!=1) return 0;
    if(owned_image) return owned_image==image && owned_static_isolation==static_isolation;
    if(image<0x10000 || image>UINT32_MAX-0x4cff85) return 0;
    for(i=0;i<PATCH_COUNT;i++) {
        uintptr_t address=image+offsets[i];
        if(!VirtualQuery((void *)address,&region,sizeof(region)) || region.State!=MEM_COMMIT ||
            region.Protect!=PAGE_EXECUTE_READ || (uintptr_t)region.BaseAddress+region.RegionSize<address+lengths[i] ||
            memcmp((void *)address,baseline(i,static_isolation),lengths[i])) return 0;
    }
    /* These persistent lookup sites are never written by this module. Check
     * the whole opcode/argument ranges against the selected disk baseline. */
    for(i=0;i<4;i++) {
        uintptr_t address=image+lookup_offsets[i];
        if(!VirtualQuery((void *)address,&region,sizeof(region)) || region.State!=MEM_COMMIT ||
            region.Protect!=PAGE_EXECUTE_READ || (uintptr_t)region.BaseAddress+region.RegionSize<address+lookup_lengths[i] ||
            memcmp((void *)address,static_isolation?lookup_isolated[i]:lookup_original[i],lookup_lengths[i])) return 0;
    }
    return 1;
}
int av_ladder_ui_install(uintptr_t image,int static_isolation) {
    unsigned i;
    if(owned_image) return owned_image==image && owned_static_isolation==static_isolation;
    if(!av_ladder_ui_validate(image,static_isolation)) return 0;
    replacement[0][0]=0xe9;
    uint32_t relative=(uint32_t)(uintptr_t)av_ladder_ui_route-(uint32_t)(image+offsets[0]+5);
    memcpy(replacement[0]+1,&relative,4);
    for(i=1;i<4;i++) {memcpy(replacement[i],original[i],5);replacement[i][1]=1;replacement[i][2]=0;}
    /* 0079dc70: create N buttons, newest first, with IDs N-1 ... 0.
     * 0079e6e0: skip the legacy model (-1 + 1 = 0 iterations), then visit
     * modern seasons 1 ... N with independent button IDs 0 ... N-1.
     * No season zero, old official rows, or official selector mutation. */
    const uint8_t count[9]={0x8b,0x40,0x20,0x48,0x90,0x90,0x90,0x90,0x90};
    const uint8_t no_legacy[3]={0x83,0xc8,0xff};
    memcpy(replacement[4],count,sizeof(count));
    memcpy(replacement[5],no_legacy,sizeof(no_legacy));
    memcpy(replacement[6],original[6],10);replacement[6][6]=1;
    memset(replacement[7],0x90,8);replacement[7][0]=0xe9;
    relative=(uint32_t)(uintptr_t)av_ladder_ui_history_season-(uint32_t)(image+offsets[7]+5);
    memcpy(replacement[7]+1,&relative,4);
    /* Original 00882880 consumes four DWORDs (RET 16), returning boolean AL.
     * Block retained original-vtable pointers and direct calls as well as the
     * private vtable upload stub. No caller-selected score is authoritative.
     * Include this gate in the same validate-all/rollback patch transaction. */
    memcpy(replacement[8],no_upload,sizeof(no_upload));
    av_ladder_ui_tail=image+offsets[0]+5;owned_image=image;owned_static_isolation=static_isolation;
    for(i=0;i<PATCH_COUNT;i++) if(!write_code(image+offsets[i],replacement[i],lengths[i])) {
        /* Keep ownership if rollback cannot finish; the caller must retain its
         * pinned module and may retry restoration, never free a live thunk. */
        (void)av_ladder_ui_restore();return 0;
    }
    return 1;
}
