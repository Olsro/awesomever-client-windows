/* AwesomEver module: gives the replay uploader one more try after the connection comes back, so your replays are not lost when the network blinked during a match.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Retry native replay buffers once after a Cloud reconnect. The original HTTP
 * uploader still owns bytes, requests and acknowledgements. Never acknowledge
 * a failed upload, change an identity/credential, or retry an offline request. */
#include "replay_recovery.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error This adapter requires the owned Windows x86 client.
#endif
#define CALL_RVA 0x7121abu
#define UPDATE_RVA 0x1b4160u
#define MAX_JOBS 1024u
#define MAX_BYTES (128u*1024u*1024u)
#define WINDOW_MS 30000u
#define SETTLE_MS 3000u
static uintptr_t game_image;
/* Referenced from the register-preserving assembly bridge. */
static uintptr_t original_update __attribute__((used));
typedef struct {uintptr_t address;uint32_t start,end;} Job;
static struct {
    uintptr_t uploader,world;uint64_t room,next_poll,reconnected;
    int was_connected,observed_outage,window;
    Job excluded[MAX_JOBS],retried[MAX_JOBS];unsigned excluded_count,retried_count;
} recovery;
static int readable(uintptr_t address,size_t size,int write) {
    MEMORY_BASIC_INFORMATION region;
    if(!address||size>MAX_BYTES||address>UINTPTR_MAX-size||
       !VirtualQuery((void *)address,&region,sizeof(region))||region.State!=MEM_COMMIT||
       (region.Protect&(PAGE_GUARD|PAGE_NOACCESS)))return 0;
    DWORD allowed=write?(PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY):
        (PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY);
    return (region.Protect&allowed)&&address+size<=(uintptr_t)region.BaseAddress+region.RegionSize;
}
static uint32_t word(uintptr_t address) {uint32_t value=0;if(readable(address,4,0))memcpy(&value,(void *)address,4);return value;}
static int byte_is(uintptr_t address,unsigned char value) {return readable(address,1,0)&&*(unsigned char *)address==value;}
static int typed(uintptr_t address,uint32_t rva) {return address&&word(address)==game_image+rva;}
static int seen(const Job *list,unsigned count,Job job) {
    for(unsigned i=0;i<count;i++)if(list[i].address==job.address&&list[i].start==job.start&&list[i].end==job.end)return 1;
    return 0;
}
static int context(uintptr_t uploader,uintptr_t *world,uintptr_t *session,uint64_t *room,int *connected) {
    uintptr_t frame,descriptor,match,root,network,singleton,cloud,transport,ws,recorder,member,registry;
    if(!typed(uploader,0xb4e054)||!byte_is(uploader+0x24,1)||!byte_is(uploader+0x54,1))return 0;
    frame=word(game_image+0xccf800);if(!frame)return 0;frame=word(frame);
    if(!typed(frame,0xbac904))return 0;
    *world=word(frame+0xcc);
    if(!typed(*world,0xbac840)||word(uploader+8)!=*world||
       !byte_is(*world+0x20,1)||!byte_is(*world+0x17,0)||word(*world+0x10c)!=2||word(*world+0x1c))return 0;
    recorder=word(*world+0xd4);if(!recorder||word(recorder+0x60)!=uploader)return 0;
    *session=word(*world+0x40);if(!typed(*session,0xb56430))return 0;
    descriptor=word(*world+0x38);if(!descriptor)return 0;
    match=word(descriptor+0xc);
    if(!typed(match,0xb619a8)||word(*session+0x2c)!=match||word(match+0x448)!=3||
       !readable(match+0x68,8,0)||!readable(*session+8,8,0))return 0;
    uint64_t session_room;memcpy(room,(void *)(match+0x68),8);memcpy(&session_room,(void *)(*session+8),8);
    if(!*room||*room>INT64_MAX||*room!=session_room)return 0;
    /* Original setter 00643700 uses the first local member in this registry. */
    registry=word(match+0x88);if(!registry)return 0;
    uintptr_t begin=word(registry+0x18),end=word(registry+0x1c);
    if(!begin||end<begin||end-begin!=4)return 0;
    member=word(begin);
    if(!typed(member,0xb53ad0)||!typed(member+0x558,0xb4056c)||
       !byte_is(member+0x56c,1)||!readable(member+0x55d,2,0)||
       *(unsigned char *)(member+0x55d)>2||*(unsigned char *)(member+0x55e)>2)return 0;
    root=word(game_image+0xccf4a8);if(!typed(root,0xb55ea4))return 0;
    network=word(root+0xe0);if(!typed(network,0xb50774))return 0;
    singleton=word(game_image+0xccf830);if(!singleton)return 0;
    cloud=word(singleton+8);if(!cloud)return 0;
    transport=word(cloud+0x24);if(!transport)return 0;
    ws=word(transport+0xc0);if(!ws||!readable(ws+0x58,4,0))return 0;
    *connected=byte_is(network+0x14,1)&&word(ws+0x58)==0;
    return 1;
}
static int queue(uintptr_t uploader,uintptr_t *begin,unsigned *count) {
    uintptr_t end=word(uploader+0x40);*begin=word(uploader+0x3c);
    if(end<*begin||(end-*begin)%4||end-*begin>MAX_JOBS*4)return 0;
    *count=(unsigned)((end-*begin)/4);
    if(!*count)return 1;
    if(!readable(*begin,*count*4,0))return 0;
    uint64_t total=0;
    /* Validate the entire queue before changing any retry counter. */
    for(unsigned i=0;i<*count;i++) {
        uintptr_t job=word(*begin+4*i);
        if(!readable(job,0x60,1))return 0;
        float start,end_time;memcpy(&start,(void *)job,4);memcpy(&end_time,(void *)(job+4),4);
        if(!(start>=0&&start<=end_time&&end_time<=86400)||word(job+0xc)>3||word(job+0x38)>5||word(job+0x5c)>5)return 0;
        for(unsigned offset=0x30;offset<=0x54;offset+=0x24) {
            unsigned bytes=word(job+offset+4);uintptr_t data=word(job+offset);
            if(bytes>1024u*1024u||(bytes&&!readable(data,bytes,0)))return 0;
            total+=bytes;if(total>MAX_BYTES)return 0;
        }
    }
    return 1;
}
static Job identity(uintptr_t job) {return (Job){job,word(job),word(job+4)};}
static int failed(uintptr_t job) {return word(job+0xc)==3&&(word(job+0x38)==5||word(job+0x5c)==5);}
static void tick(uintptr_t uploader,uint64_t now) {
    uintptr_t world,session,begin;uint64_t room;unsigned count;int connected;
    if(!context(uploader,&world,&session,&room,&connected))return;
    if(recovery.uploader!=uploader||recovery.world!=world||recovery.room!=room) {
        memset(&recovery,0,sizeof(recovery));recovery.uploader=uploader;recovery.world=world;recovery.room=room;
        recovery.was_connected=connected;
        /* Do not recover a session first observed already disconnected. */
        return;
    }
    if(now<recovery.next_poll)return;
    recovery.next_poll=now+250;
    if(!connected&&recovery.was_connected) {
        recovery.observed_outage=0;recovery.window=0;
        recovery.excluded_count=recovery.retried_count=0;
        if(queue(uploader,&begin,&count)) {
            for(unsigned i=0;i<count;i++) {uintptr_t job=word(begin+4*i);if(failed(job))recovery.excluded[recovery.excluded_count++]=identity(job);}
            recovery.observed_outage=1;
        }
    }
    if(connected&&!recovery.was_connected&&recovery.observed_outage) {
        recovery.reconnected=now;recovery.window=1;recovery.observed_outage=0;
    }
    recovery.was_connected=connected;
    if(!connected||!recovery.window)return;
    if(now-recovery.reconnected>WINDOW_MS) {recovery.window=0;return;}
    if(now-recovery.reconnected<SETTLE_MS||!queue(uploader,&begin,&count))return;
    unsigned changed=0;
    for(unsigned i=0;i<count;i++) {
        uintptr_t job=word(begin+4*i);Job id=identity(job);
        if(!failed(job)||seen(recovery.excluded,recovery.excluded_count,id)||seen(recovery.retried,recovery.retried_count,id))continue;
        if(recovery.retried_count==MAX_JOBS)break;
        /* Leave both status fields and every payload byte intact. The original
         * update loop retries only failed tracks and waits 4 seconds first. */
        uint32_t zero=0;float delay=4.0f;
        memcpy((void *)(job+0xc),&zero,4);memcpy((void *)(job+0x10),&zero,4);memcpy((void *)(job+0x14),&delay,4);
        recovery.retried[recovery.retried_count++]=id;++changed;
    }
    if(changed) {
        /* Re-report the still-enabled native upload option using its original
         * setter. This is consent, never a Steam approval or a write grant. */
        ((void (__attribute__((thiscall)) *)(void *,int))(game_image+0x243700))((void *)session,1);
    }
}
#ifdef AV_REPLAY_RECOVERY_TEST
void av_replay_recovery_test_tick(uintptr_t uploader,uint64_t now) {tick(uploader,now);}
#endif
static void __attribute__((cdecl,used,noinline)) before_update(uintptr_t uploader) {
    DWORD error=GetLastError();tick(uploader,GetTickCount64());SetLastError(error);
}
/* Native dt is in XMM1, not a C argument. Preserve all registers, flags and
 * x87/SSE state before tail-calling the unmodified updater. Only this one
 * active-world call is redirected; shutdown/menu replay updates are untouched. */
static void __attribute__((naked)) update_bridge(void) {
    __asm__ volatile(
        "pushfl;pushal;movl %esp,%ebx;subl $528,%esp;andl $-16,%esp;fxsave (%esp);"
        "pushl 24(%ebx);call _before_update;addl $4,%esp;fxrstor (%esp);"
        "movl %ebx,%esp;popal;popfl;jmp *_original_update");
}
int av_replay_recovery_install(uintptr_t image) {
    unsigned char *call=(unsigned char *)(image+CALL_RVA),expected[5]={0xe8,0,0,0,0},patch[5]={0xe8,0,0,0,0};
    uint32_t relative=UPDATE_RVA-CALL_RVA-5;DWORD protection,restored;
    memcpy(expected+1,&relative,4);
    const unsigned char original_prefix[]={0x55,0x8b,0xec,0x6a,0xff};
    const unsigned char owner_load[]={0x8b,0x8f,0xd4,0,0,0,0x8b,0x49,0x60};
    if(memcmp(call,expected,5)||memcmp(call-9,owner_load,9)||
       memcmp((void *)(image+UPDATE_RVA),original_prefix,5))return 0;
    relative=(uint32_t)(uintptr_t)update_bridge-(uint32_t)(uintptr_t)(call+5);memcpy(patch+1,&relative,4);
    if(!VirtualProtect(call,5,PAGE_EXECUTE_READWRITE,&protection))return 0;
    game_image=image;original_update=image+UPDATE_RVA;memset(&recovery,0,sizeof(recovery));memcpy(call,patch,5);
    if(!FlushInstructionCache(GetCurrentProcess(),call,5)||!VirtualProtect(call,5,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),73);ExitProcess(73);
    }
    return 1;
}
