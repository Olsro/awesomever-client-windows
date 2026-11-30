/* AwesomEver module: coordinates the ranking worker, its thread and the installed hooks, and stops everything cleanly on shutdown.
 */
#define AV_LADDER_BRIDGE_DLL
#include "ladder_bridge.h"
#include "ladder_worker.h"
#include "ladder_native_delivery.h"
#include "ladder_native_hooks.h"
#include <windows.h>
struct AvLadderBridge {
    DWORD thread;volatile LONG detached;
    AvLadderWorker *worker;AvNativeDelivery *delivery;
    AvLadderCoordinator coordinator;
};
static uint32_t submit(void *w,const AvLadderRequest *q) {return av_ladder_worker_submit(w,q);}
static int poll(void *w,uint32_t id,uint8_t *packet,size_t *length,int *error) {
    long status;return av_ladder_worker_poll(w,id,packet,length,&status,error);
}
static void cancel(void *w,uint32_t id) {(void)av_ladder_worker_cancel(w,id);}
static uint64_t capture(void *d,uint32_t id,const AvLadderRequest *q) {return av_ladder_delivery_capture(d,id,q);}
static int pending(void *d,uint64_t id) {return av_ladder_delivery_pending(d,id);}
static int complete(void *d,uint64_t id,const uint8_t *packet,size_t length) {
    return av_ladder_delivery_complete(d,id,packet,length);
}
static void abandon(void *d,uint64_t id) {(void)av_ladder_delivery_cancel(d,id);}
static uint64_t capture_selection(void *d,uint32_t ticket,uint32_t season,const uint64_t *ids,uint32_t count) {
    return av_ladder_delivery_capture_selection(d,ticket,season,ids,count);
}
static int selection_next(void *d,uint64_t lease,AvLadderRequest *q) {
    return av_ladder_delivery_selection_next(d,lease,q);
}
static int selection_append(void *d,uint64_t lease,const uint8_t *packet,size_t length) {
    return av_ladder_delivery_selection_append(d,lease,packet,length);
}
static int selection_restart(void *d,uint64_t lease) {return av_ladder_delivery_selection_restart(d,lease);}
static int game_thread(AvLadderBridge *b) {
    return b && GetCurrentThreadId()==b->thread && !InterlockedCompareExchange(&b->detached,0,0);
}
AvLadderBridge *av_ladder_bridge_open(const AvLadderTransport *config) {
    AvLadderBridge *b;AvNativeDelivery *d;AvLadderCoordinatorOps ops;
    if(!config || !(d=av_ladder_delivery_open(config->own_platform_id))) return NULL;
    b=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*b));
    if(!b) {av_ladder_delivery_close(d);return NULL;}
    b->thread=GetCurrentThreadId();b->delivery=d;b->worker=av_ladder_worker_start(config);
    if(!b->worker) {av_ladder_delivery_close(d);HeapFree(GetProcessHeap(),0,b);return NULL;}
    ops=(AvLadderCoordinatorOps){b->worker,d,submit,poll,cancel,capture,pending,complete,abandon,
        capture_selection,selection_next,selection_append,selection_restart};
    /* All callbacks and the identity were checked above; initialization cannot
     * fail after the worker starts. The worker owns its configuration strings. */
    (void)av_ladder_coordinator_init(&b->coordinator,config->own_platform_id,&ops);
    return b;
}
int av_ladder_bridge_expect_table(AvLadderBridge *b,const uint32_t table[16]) {
    return game_thread(b) && av_ladder_delivery_expect_table(b->delivery,table);
}
int av_ladder_bridge_restore_replaced_manager(AvLadderBridge *b) {
    return game_thread(b)?av_ladder_delivery_restore_replaced_manager(b->delivery):-1;
}
void *av_ladder_bridge_ranking(AvLadderBridge *b) {
    return game_thread(b)?av_ladder_delivery_ranking(b->delivery):NULL;
}
int av_ladder_bridge_static_isolation(AvLadderBridge *b) {
    return game_thread(b)?av_ladder_delivery_static_isolation(b->delivery):-1;
}
int av_ladder_bridge_identity_matches(AvLadderBridge *b) {
    return game_thread(b) && av_ladder_delivery_identity_matches(b->delivery);
}
int av_ladder_bridge_claim_frame(AvLadderBridge *b,uintptr_t caller) {
    unsigned i;
    if(!b || InterlockedCompareExchange(&b->detached,0,0)) return 0;
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(b->coordinator.jobs[i].worker_id) return 0;
    if(!av_ladder_delivery_claim_frame(b->delivery,caller)) return 0;
    b->thread=GetCurrentThreadId();return 1;
}
int av_ladder_bridge_metadata_read(AvLadderBridge *b,uint32_t season,AvLadderSeasonMetadata *out) {
    if(!game_thread(b)) {if(out) ZeroMemory(out,sizeof(*out));return 0;}
    return av_ladder_coordinator_metadata_read(&b->coordinator,season,GetTickCount(),out);
}
int av_ladder_bridge_metadata(AvLadderBridge *b,uint32_t season,AvLadderSeasonMetadata *out) {
    if(!game_thread(b)) {if(out) ZeroMemory(out,sizeof(*out));return 0;}
    return av_ladder_coordinator_metadata(&b->coordinator,season,GetTickCount(),out);
}
int av_ladder_bridge_request(AvLadderBridge *b,uint32_t ticket,const AvLadderRequest *q) {
    return game_thread(b) && av_ladder_coordinator_request(&b->coordinator,ticket,q,GetTickCount());
}
int av_ladder_bridge_selection(AvLadderBridge *b,uint32_t ticket,uint32_t season,const uint64_t *ids,uint32_t count) {
    return game_thread(b) && av_ladder_coordinator_selection(&b->coordinator,ticket,season,ids,count,GetTickCount());
}
int av_ladder_bridge_frame_work(AvLadderBridge *b,AvLadderSeasonMetadata *out) {
    if(!game_thread(b)) {if(out) ZeroMemory(out,sizeof(*out));return 0;}
    return av_ladder_coordinator_frame_work(&b->coordinator,GetTickCount(),out);
}
int av_ladder_bridge_pump(AvLadderBridge *b) {
    return game_thread(b)?av_ladder_coordinator_pump(&b->coordinator,GetTickCount()):0;
}
int av_ladder_bridge_detach(AvLadderBridge *b) {
    if(!game_thread(b) || av_ladder_hooks_installed_for(b)) return 0;
    av_ladder_coordinator_detach(&b->coordinator);
    if(!av_ladder_delivery_close(b->delivery)) return 0;
    b->delivery=NULL;InterlockedExchange(&b->detached,1);return 1;
}
int av_ladder_bridge_stop(AvLadderBridge *b) {
    if(!b) return 1;
    if(GetCurrentThreadId()==b->thread || !InterlockedCompareExchange(&b->detached,0,0)) return 0;
    if(!av_ladder_worker_stop(b->worker)) return 0;
    SecureZeroMemory(b,sizeof(*b));HeapFree(GetProcessHeap(),0,b);return 1;
}
