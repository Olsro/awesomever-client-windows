/* AwesomEver module: installs the in-game ranking display hooks after checking the game's original bytes.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#define AV_NATIVE_HOOKS_DLL
#include "ladder_native_hooks.h"
#include "ladder_ui.h"
#include "ladder_leagues.h"
#include "memory_resident.h"
#include "code_lifetime.h"
#include <windows.h>
#include <string.h>
#include <limits.h>

static struct {
    AvLadderBridge *owner;void *ranking;DWORD thread;
    uint32_t original_table,original_selector,table[16];
    volatile LONG frame_state;int (*frame_callback)(void);
    volatile LONG code_state;
    AvLadderLeagues leagues;
    int static_isolation;
} hook;
volatile uint32_t av_ladder_hook_diagnostics[12]={1};
/* Separate stable export: schema and last install stage, no player data. */
__declspec(dllexport) volatile uint32_t av_ladder_hooks_startup_diagnostic[2]={1,0};
__declspec(dllexport) volatile uint32_t av_ladder_uninstall_diagnostic[2]={1,0};
#define UNINSTALL_STAGE(value) (av_ladder_uninstall_diagnostic[1]=(value))
#define INSTALL_STAGE(value) (av_ladder_hooks_startup_diagnostic[1]=(value))
static void diagnostic_count(unsigned index) {
    InterlockedIncrement((volatile LONG *)&av_ladder_hook_diagnostics[index]);
}
static int memory(const void *p,size_t length,int write) {
    uintptr_t start=(uintptr_t)p,end=start+length;
    if(start<0x10000 || end<start || end>UINT32_MAX) return 0;
    if(av_pages_resident(start,end,write)) return 1;
    while(start<end) {
        MEMORY_BASIC_INFORMATION info;DWORD protection;uintptr_t next;
        if(!VirtualQuery((const void *)start,&info,sizeof(info)) || info.State!=MEM_COMMIT ||
           (info.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return 0;
        protection=info.Protect&0xff;
        if(protection!=PAGE_READONLY && protection!=PAGE_READWRITE && protection!=PAGE_WRITECOPY &&
           protection!=PAGE_EXECUTE_READ && protection!=PAGE_EXECUTE_READWRITE && protection!=PAGE_EXECUTE_WRITECOPY) return 0;
        if(write && protection!=PAGE_READWRITE && protection!=PAGE_WRITECOPY &&
           protection!=PAGE_EXECUTE_READWRITE && protection!=PAGE_EXECUTE_WRITECOPY) return 0;
        next=(uintptr_t)info.BaseAddress+info.RegionSize;if(next<=start) return 0;
        start=next<end?next:end;
    }
    return 1;
}
static uint32_t word(const void *p) {uint32_t value;memcpy(&value,p,4);return value;}
static int active(void *ranking) {
    return hook.owner && GetCurrentThreadId()==hook.thread && ranking==hook.ranking &&
        av_ladder_bridge_ranking(hook.owner)==ranking;
}
static int metadata(void *ranking,uint32_t mode,uint32_t season,AvLadderSeasonMetadata *out,int public_read) {
    av_ladder_hook_diagnostics[5]=mode;av_ladder_hook_diagnostics[6]=season;
    if(hook.owner && GetCurrentThreadId()!=hook.thread) diagnostic_count(4);
    /* Only population/readiness may use this public snapshot. It contains no
     * player identity, rank or score, and cannot submit or complete a request.
     * A refresh and every ticket path retain fresh identity verification. */
    int valid=hook.code_state==1 && mode==1 && season<=INT32_MAX && active(ranking) &&
        ((public_read && av_ladder_bridge_metadata_read(hook.owner,season,out)) ||
         (av_ladder_bridge_identity_matches(hook.owner) &&
          av_ladder_bridge_metadata(hook.owner,season,out)));
    if(valid) {diagnostic_count(3);av_ladder_hook_diagnostics[10]=out->population;}
    else diagnostic_count(9);
    return valid;
}
static int __attribute__((thiscall)) population(void *ranking,uint32_t mode,uint32_t season,uint8_t *ready) {
    AvLadderSeasonMetadata value;
    if(!memory(ready,1,1)) return -1;
    *ready=0;if(!metadata(ranking,mode,season,&value,1)) return -1;
    *ready=1;return (int)value.population;
}
static uint8_t __attribute__((thiscall)) available(void *ranking,uint32_t mode,uint32_t season) {
    AvLadderSeasonMetadata value;return (uint8_t)metadata(ranking,mode,season,&value,1);
}
/* Original 008823d0 consumes one opaque frame argument (RET 4). Preserve its
 * stack ABI even though private network pumping does not use that argument. */
static void __attribute__((thiscall)) update(void *ranking,uint32_t frame_bits) {
    AvLadderSeasonMetadata value;
    (void)frame_bits;
    if(ranking==hook.ranking && InterlockedCompareExchange(&hook.frame_state,0,0)==1)
        (void)av_ladder_hooks_claim_frame(hook.owner,(uintptr_t)__builtin_return_address(0));
    if(hook.owner && GetCurrentThreadId()!=hook.thread) diagnostic_count(2);
    /* Let the startup owner process stop/timeout before the first code write.
     * A preflight callback cannot announce installation while code_state is 0.
     * The second callback below reports the completed transaction or failure. */
    if(hook.owner && hook.frame_state==3 && ranking==hook.ranking &&
       GetCurrentThreadId()==hook.thread && !hook.code_state &&
       hook.frame_callback && !hook.frame_callback()) return;
    /* The window/bootstrap only publishes an aligned vtable pointer. Apply
     * executable patches after the exact native return site claims the frame.
     * Revalidate every code site, since bootstrap's read-only check can age. */
    if(hook.owner && ranking==hook.ranking && hook.frame_state==3 &&
       GetCurrentThreadId()==hook.thread && !hook.code_state && active(ranking) &&
       av_ladder_bridge_identity_matches(hook.owner)) {
        InterlockedExchange(&hook.code_state,
            av_ladder_ui_install((uintptr_t)GetModuleHandleW(NULL),hook.static_isolation)?1:-1);
    }
    /* A stop requested by the window must still be processed if Steam logs
     * out or the scoped platform changes. The callback only runs on the
     * already claimed frame, before refusing any further network/delivery. */
    if(hook.owner && hook.frame_state==3 && ranking==hook.ranking && GetCurrentThreadId()==hook.thread &&
       hook.frame_callback && !hook.frame_callback()) return;
    if(hook.code_state!=1 || !active(ranking)) return;
    /* Idle frames neither submit nor apply data. Avoid synchronous Steam IPC
     * unless the coordinator has work or the native league model needs updating.
     * Stop/admission callbacks above still run every frame; every operation
     * below retains its fresh Steam identity check and native memory guards. */
    if(!av_ladder_bridge_frame_work(hook.owner,&value) && value.valid &&
       !av_ladder_leagues_needs_refresh(&hook.leagues,(uintptr_t)GetModuleHandleW(NULL),ranking,&value,GetTickCount())) return;
    if(!av_ladder_bridge_identity_matches(hook.owner)) return;
    diagnostic_count(1);
    (void)av_ladder_bridge_pump(hook.owner);
    if(av_ladder_bridge_metadata(hook.owner,0,&value) && active(ranking) &&
        memory((uint8_t *)ranking+0x20,4,1)) {
        memcpy((uint8_t *)ranking+0x20,&value.season,4);
        if(av_ladder_leagues_refresh(&hook.leagues,(uintptr_t)GetModuleHandleW(NULL),ranking,&value,GetTickCount())==2)
            diagnostic_count(11);
    }
}
static uint8_t __attribute__((thiscall)) page(void *ranking,uint32_t ticket,uint32_t mode,
    uint32_t season,uint32_t from,uint32_t count) {
    AvLadderRequest q;AvLadderSeasonMetadata value;
    diagnostic_count(7);
    if(!count || count>AV_LADDER_MAX_ROWS || from>INT32_MAX || !metadata(ranking,mode,season,&value,0)) return 0;
    memset(&q,0,sizeof(q));q.season=value.season;q.from=from?from:1;q.limit=count;
    return (uint8_t)av_ladder_bridge_request(hook.owner,ticket,&q);
}
static uint8_t __attribute__((thiscall)) selected(void *ranking,uint32_t ticket,uint32_t mode,
    uint32_t season,const uint32_t vector[3]) {
    uint32_t begin,end,capacity,count;AvLadderRequest q;AvLadderSeasonMetadata value;
    InterlockedIncrement((volatile LONG *)&av_ladder_hook_diagnostics[8]);
    if(!metadata(ranking,mode,season,&value,0) || !memory(vector,12,0)) return 0;
    begin=word(vector);end=word(vector+1);capacity=word(vector+2);
    if(begin>end || end>capacity || (!begin && capacity) || (end-begin)%8 || (capacity-begin)%8) return 0;
    count=(end-begin)/8;
    /* Copy/validate the full selection before its source vector can disappear.
     * Native completion waits for every bounded batch, including empty reads. */
    if(count>AV_LADDER_MAX_SELECTION || (count && !memory((void *)(uintptr_t)begin,end-begin,0))) return 0;
    if(count>AV_LADDER_MAX_ROWS) return (uint8_t)av_ladder_bridge_selection(hook.owner,ticket,value.season,
        (const uint64_t *)(uintptr_t)begin,count);
    memset(&q,0,sizeof(q));q.season=value.season;q.from=1;q.limit=1;
    q.kind=AV_LADDER_SELECTED;q.selected_count=count;
    if(count) memcpy(q.selected,(void *)(uintptr_t)begin,end-begin);
    return (uint8_t)av_ladder_bridge_request(hook.owner,ticket,&q);
}
static uint8_t __attribute__((thiscall)) upload(void *ranking,uint32_t a,uint32_t b,uint32_t c,uint32_t d) {
    /* Server match results, never client-selected scores, own the private ladder.
     * Return the original unavailable-upload convention; touch no score object. */
    (void)ranking;(void)a;(void)b;(void)c;(void)d;return 0;
}
int av_ladder_hooks_installed_for(AvLadderBridge *b) {return b && hook.owner==b;}
int av_ladder_hooks_arm_frame(AvLadderBridge *b,int (*callback)(void)) {
    if(hook.owner!=b || !active(hook.ranking) || !callback || hook.frame_state) return 0;
    hook.frame_callback=callback;InterlockedExchange(&hook.frame_state,1);return 1;
}
int av_ladder_hooks_claim_frame(AvLadderBridge *b,uintptr_t caller) {
    if(!b || hook.owner!=b || InterlockedCompareExchange(&hook.frame_state,2,1)!=1) return 0;
    if(!av_ladder_bridge_claim_frame(b,caller)) {
        InterlockedExchange(&hook.frame_state,1);return 0;
    }
    hook.thread=GetCurrentThreadId();InterlockedExchange(&hook.frame_state,3);return 1;
}
int av_ladder_hooks_frame_owner(AvLadderBridge *b) {
    return b && hook.owner==b && hook.frame_state==3 && GetCurrentThreadId()==hook.thread;
}
int av_ladder_hooks_code_state(AvLadderBridge *b) {
    return hook.owner==b && b?(int)InterlockedCompareExchange(&hook.code_state,0,0):-1;
}
int av_ladder_hooks_cancel_bootstrap(AvLadderBridge *b) {
    if(!b || hook.owner!=b || GetCurrentThreadId()!=hook.thread || hook.code_state ||
       InterlockedCompareExchange(&hook.frame_state,4,1)!=1) return 0;
    if(av_ladder_hooks_uninstall(b)) return 1;
    InterlockedExchange(&hook.frame_state,1);return 0;
}
int av_ladder_hooks_install(AvLadderBridge *b) {
    AvLadderSeasonMetadata value;uint8_t *ranking;uint32_t original;HMODULE pinned;int static_isolation;
    INSTALL_STAGE(1);
    if(hook.owner) return hook.owner==b && active(hook.ranking);
    INSTALL_STAGE(2);
    ranking=av_ladder_bridge_ranking(b);
    static_isolation=av_ladder_bridge_static_isolation(b);
    if(!ranking || !memory(ranking,0x9c,1)) return 0;
    INSTALL_STAGE(3);
    if(!av_ladder_bridge_identity_matches(b)) return 0;
    INSTALL_STAGE(4);
    if(!av_ladder_bridge_metadata(b,0,&value)) return 0;
    INSTALL_STAGE(5);
    if(!av_ladder_ui_validate((uintptr_t)GetModuleHandleW(NULL),static_isolation)) return 0;
    INSTALL_STAGE(6);
    original=word(ranking);if(!memory((void *)(uintptr_t)original,64,0)) return 0;
    memcpy(hook.table,(void *)(uintptr_t)original,64);
    hook.table[3]=(uint32_t)(uintptr_t)population;
    hook.table[5]=(uint32_t)(uintptr_t)available;
    hook.table[7]=(uint32_t)(uintptr_t)update;
    hook.table[11]=(uint32_t)(uintptr_t)available;
    hook.table[13]=(uint32_t)(uintptr_t)page;
    hook.table[14]=(uint32_t)(uintptr_t)selected;
    hook.table[15]=(uint32_t)(uintptr_t)upload;
    /* The loader must call this outside DllMain. Pin this small adapter module
     * for process lifetime so native vtable pointers cannot target unloaded code. */
    INSTALL_STAGE(7);
    if(!av_memory_code_pin((uintptr_t)av_ladder_hooks_install,&pinned) ||
       !av_ladder_bridge_expect_table(b,hook.table)) return 0;
    hook.owner=b;hook.ranking=ranking;hook.thread=GetCurrentThreadId();
    hook.static_isolation=static_isolation;
    InterlockedExchange(&hook.code_state,0);
    memset(&hook.leagues,0,sizeof(hook.leagues));
    hook.original_table=original;hook.original_selector=word(ranking+0x20);
    INSTALL_STAGE(8);
    if((uint32_t)InterlockedCompareExchange((volatile LONG *)ranking,(LONG)(uintptr_t)hook.table,(LONG)original)!=original) {
        hook.owner=NULL;hook.ranking=NULL;return 0;
    }
    memcpy(ranking+0x20,&value.season,4);
    INSTALL_STAGE(100);
    return 1;
}
int av_ladder_hooks_uninstall(AvLadderBridge *b) {
    void *ranking;int restored_manager=0;
    if(!hook.owner) return 1;
    UNINSTALL_STAGE(2);
    if(hook.owner!=b || GetCurrentThreadId()!=hook.thread) return 0;
    UNINSTALL_STAGE(3);
    if(!av_ladder_ui_restore()) return 0;
    UNINSTALL_STAGE(4);
    ranking=av_ladder_bridge_ranking(b);
    if(ranking==hook.ranking) {
        UNINSTALL_STAGE(5);
        if(!memory(ranking,0x9c,1) ||
           !av_ladder_bridge_expect_table(b,(const uint32_t *)(uintptr_t)hook.original_table)) return 0;
        UNINSTALL_STAGE(6);
        if((uint32_t)InterlockedCompareExchange((volatile LONG *)ranking,(LONG)hook.original_table,
           (LONG)(uintptr_t)hook.table)!=(uint32_t)(uintptr_t)hook.table) return 0;
        memcpy((uint8_t *)ranking+0x20,&hook.original_selector,4);
    }
    else {
        /* Loading can replace the ticket manager before the first frame.
         * The normal delivery scope is rightly invalid, but leaving our table
         * on this same authoritative object would block every later attempt. */
        restored_manager=av_ladder_bridge_restore_replaced_manager(b);
        if(restored_manager<0) return 0;
    }
    /* If the original destructor/recreation already removed this object, never
     * write into a replacement or stale allocation. Delivery's scope guards
     * have invalidated it, and detachment may still release adapter state. */
    /* An old object may still be awaiting its original destructor after the
     * authoritative platform changed. Keep the pinned table intact: its
     * destructor/clock/factory slots must remain callable even after detachment.
     * Private methods reject it once the owner/scope is cleared. */
    UNINSTALL_STAGE(restored_manager?102:ranking==hook.ranking?100:101);
    hook.owner=NULL;hook.ranking=NULL;hook.thread=0;
    hook.frame_callback=NULL;InterlockedExchange(&hook.frame_state,0);return 1;
}
