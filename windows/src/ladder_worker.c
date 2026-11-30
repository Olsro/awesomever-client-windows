/* AwesomEver module: a tiny background queue that fetches rankings off the game's frame thread, one job at a time.
 */
#define AV_LADDER_BUILD_DLL
#include "ladder_worker.h"
#include <windows.h>
#include <string.h>

#define JOBS 32
enum { EMPTY=0, QUEUED=1, RUNNING=2, READY=3, CANCELLED=4 };
typedef struct {
    uint32_t id;DWORD queued_at;int state,error;AvLadderRequest request;
    uint64_t epoch;
    uint8_t packet[AV_LADDER_MAX_PACKET];size_t length;long status;
} Job;
struct AvLadderWorker {
    CRITICAL_SECTION lock;HANDLE wake,thread;int stopping;
    uint32_t next_id;AvLadderTransport config;
    char endpoint[1001],ca_file[4096],pin[53],key[44],identity_file[4096];
    char authority[AV_LADDER_PEM_CAPACITY];AvLadderMemoryTransport memory;
    Job jobs[JOBS];
};
static volatile LONG occupied=0;
static DWORD WINAPI run(LPVOID context) {
    AvLadderWorker *w=(AvLadderWorker *)context;
    for (;;) {
        int chosen=-1,expired;unsigned i;AvLadderRequest request;uint32_t id;
        uint8_t packet[AV_LADDER_MAX_PACKET];size_t length=0;long status=0;int error;
        EnterCriticalSection(&w->lock);
        if (w->stopping) {LeaveCriticalSection(&w->lock);break;}
        for (i=0;i<JOBS;i++) if (w->jobs[i].state==QUEUED &&
            (chosen<0||w->jobs[i].id<w->jobs[chosen].id)) chosen=(int)i;
        if (chosen<0) {LeaveCriticalSection(&w->lock);WaitForSingleObject(w->wake,INFINITE);continue;}
        w->jobs[chosen].state=RUNNING;request=w->jobs[chosen].request;id=w->jobs[chosen].id;
        uint64_t epoch=w->jobs[chosen].epoch;
        expired=GetTickCount()-w->jobs[chosen].queued_at>=12000;
        LeaveCriticalSection(&w->lock);
        if(w->config.memory&&(!epoch||w->memory.admission_epoch(w->memory.context,w->config.own_platform_id)!=epoch)){memset(packet,0,sizeof(packet));error=AV_LADDER_AUTH;}
        else if (expired) {memset(packet,0,sizeof(packet));error=AV_LADDER_UNAVAILABLE;}
        else error=av_ladder_fetch(&w->config,&request,packet,&length,&status);
        EnterCriticalSection(&w->lock);
        if (w->stopping||w->jobs[chosen].state==CANCELLED||w->jobs[chosen].id!=id)
            SecureZeroMemory(&w->jobs[chosen],sizeof(Job));
        else {
            Job *j=&w->jobs[chosen];j->error=error;j->length=length;j->status=status;j->epoch=epoch;
            memcpy(j->packet,packet,length);j->state=READY;
        }
        LeaveCriticalSection(&w->lock);SecureZeroMemory(packet,sizeof(packet));
    }
    av_ladder_transport_thread_stop();return 0;
}
AvLadderWorker *av_ladder_worker_start(const AvLadderTransport *c) {
    AvLadderWorker *w;
    if (!c||!c->endpoint||!c->public_key_pin||
        InterlockedCompareExchange(&occupied,1,0)!=0) return NULL;
    w=(AvLadderWorker *)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*w));
    if (!w) {InterlockedExchange(&occupied,0);return NULL;}
    if (!av_ladder_transport_start()) {HeapFree(GetProcessHeap(),0,w);InterlockedExchange(&occupied,0);return NULL;}
    if (!av_ladder_transport_config_valid(c)) {
        HeapFree(GetProcessHeap(),0,w);av_ladder_transport_stop();InterlockedExchange(&occupied,0);return NULL;
    }
    strcpy(w->endpoint,c->endpoint);strcpy(w->pin,c->public_key_pin);
    w->config=*c;w->config.endpoint=w->endpoint;w->config.public_key_pin=w->pin;w->next_id=1;
    if(c->memory) {
        strcpy(w->authority,c->memory->authority_pem);w->memory=*c->memory;w->memory.authority_pem=w->authority;
        w->config.memory=&w->memory;
    } else {
        strcpy(w->ca_file,c->ca_file);strcpy(w->key,c->player_key);
        w->config.ca_file=w->ca_file;w->config.player_key=w->key;
    }
    if(c->client_identity_file) {
        strcpy(w->identity_file,c->client_identity_file);w->config.client_identity_file=w->identity_file;
    }
    InitializeCriticalSection(&w->lock);w->wake=CreateEventW(NULL,FALSE,FALSE,NULL);
    if (w->wake) w->thread=CreateThread(NULL,0,run,w,0,NULL);
    if (!w->thread) {
        if (w->wake) CloseHandle(w->wake);
        DeleteCriticalSection(&w->lock);SecureZeroMemory(w,sizeof(*w));HeapFree(GetProcessHeap(),0,w);
        av_ladder_transport_stop();InterlockedExchange(&occupied,0);return NULL;
    }
    return w;
}
uint32_t av_ladder_worker_submit(AvLadderWorker *w,const AvLadderRequest *q) {
    unsigned i;uint32_t id=0;
    if (!w||!av_ladder_request_valid(q)) return 0;
    uint64_t epoch=w->config.memory?w->memory.admission_epoch(w->memory.context,w->config.own_platform_id):0;
    if(w->config.memory&&!epoch)return 0;
    EnterCriticalSection(&w->lock);
    if (!w->stopping && w->next_id) for (i=0;i<JOBS;i++) if (w->jobs[i].state==EMPTY) {
        Job *j=&w->jobs[i];j->id=id=w->next_id++;j->queued_at=GetTickCount();j->request=*q;j->epoch=epoch;j->state=QUEUED;SetEvent(w->wake);break;
    }
    LeaveCriticalSection(&w->lock);return id;
}
int av_ladder_worker_poll(AvLadderWorker *w,uint32_t id,uint8_t packet[AV_LADDER_MAX_PACKET],size_t *length,long *status,int *error) {
    unsigned i;int result=-1;
    if (length) *length=0;
    if (status) *status=0;
    if (error) *error=AV_LADDER_UNAVAILABLE;
    if (packet) memset(packet,0,AV_LADDER_MAX_PACKET);
    if (!w||!id||!packet||!length||!status||!error) return -1;
    EnterCriticalSection(&w->lock);
    for (i=0;i<JOBS;i++) if (w->jobs[i].id==id&&w->jobs[i].state!=EMPTY&&w->jobs[i].state!=CANCELLED) {
        Job *j=&w->jobs[i];result=0;
        if (j->state==READY) {
            if(w->config.memory&&(!j->epoch||w->memory.admission_epoch(w->memory.context,w->config.own_platform_id)!=j->epoch)) {
                *error=AV_LADDER_AUTH;
            } else {memcpy(packet,j->packet,j->length);*length=j->length;*status=j->status;*error=j->error;}
            SecureZeroMemory(j,sizeof(*j));result=1;
        }
        break;
    }
    LeaveCriticalSection(&w->lock);return result;
}
int av_ladder_worker_cancel(AvLadderWorker *w,uint32_t id) {
    unsigned i;int result=0;if (!w||!id) return 0;
    EnterCriticalSection(&w->lock);
    for (i=0;i<JOBS;i++) if (w->jobs[i].id==id&&w->jobs[i].state!=EMPTY) {
        if (w->jobs[i].state==RUNNING) w->jobs[i].state=CANCELLED;
        else SecureZeroMemory(&w->jobs[i],sizeof(Job));
        result=1;break;
    }
    LeaveCriticalSection(&w->lock);return result;
}
int av_ladder_worker_stop(AvLadderWorker *w) {
    if (!w) return 1;
    EnterCriticalSection(&w->lock);w->stopping=1;SetEvent(w->wake);LeaveCriticalSection(&w->lock);
    if (WaitForSingleObject(w->thread,12000)!=WAIT_OBJECT_0) return 0;
    CloseHandle(w->thread);CloseHandle(w->wake);DeleteCriticalSection(&w->lock);
    SecureZeroMemory(w,sizeof(*w));HeapFree(GetProcessHeap(),0,w);
    av_ladder_transport_stop();InterlockedExchange(&occupied,0);return 1;
}
BOOL WINAPI DllMain(HINSTANCE module,DWORD reason,LPVOID reserved) {
    (void)reserved;if (reason==DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(module);
    return TRUE;
}
