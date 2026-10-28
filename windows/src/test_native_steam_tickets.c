/* Same-thread ABI and lifetime unit test. No counterfeit DLL can pass the
 * production attach guard: these injected functions exist only in this TU. */
#include "native_steam_tickets.c"
#include <assert.h>
typedef struct {uint32_t next,size,cancelled[16];unsigned count;int online;} Fake;
static uint32_t __cdecl get(void *user,void *out,int capacity,uint32_t *length) {
    Fake *f=user;assert(capacity==2560);memset(out,0x57,(size_t)capacity);*length=f->size;return f->next;
}
static void __cdecl cancel(void *user,uint32_t handle){Fake *f=user;assert(f->count<16);f->cancelled[f->count++]=handle;}
static unsigned char __cdecl online(void *user){return ((Fake *)user)->online!=0;}
static void callback(AvSteamTickets *t,uint32_t handle,int result){uint32_t payload[2]={handle,(uint32_t)result};t->callback.vtable->run(&t->callback,payload);}
static DWORD WINAPI wrong_thread(LPVOID argument) {
    AvSteamTickets *t=argument;unsigned char bytes[2560];uint32_t n=44;
    assert(!av_steam_tickets_begin(t)&&!av_steam_tickets_decide(t,0)&&!av_steam_tickets_detach(t));
    assert(!av_steam_tickets_copy(t,bytes,&n)&&!n&&!av_steam_tickets_platform_id(t));
    callback(t,t->candidate,1);return 0;
}
int main(void) {
    Fake f={1,2560,{0},0,1};AvSteamTickets *t=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*t));assert(t);
    t->owner=GetCurrentThreadId();t->file=INVALID_HANDLE_VALUE;t->user=&f;t->get=get;t->cancel=cancel;t->logged_on=online;
    t->callback.vtable=&vtable;t->callback.id=163;t->platform_id=1;
    unsigned char bytes[2560];uint32_t n;
    assert(av_steam_tickets_begin(t)&&av_steam_tickets_poll(t)==AV_STEAM_WAITING);
    assert(!av_steam_tickets_copy(t,bytes,&n)&&!n);
    for(unsigned i=0;i<sizeof(bytes);i++)assert(!bytes[i]);
    callback(t,99,1);assert(av_steam_tickets_poll(t)==AV_STEAM_WAITING);
    HANDLE thread=CreateThread(NULL,0,wrong_thread,t,0,NULL);assert(thread&&WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);CloseHandle(thread);
    assert(av_steam_tickets_poll(t)==AV_STEAM_WAITING);
    callback(t,1,1);assert(av_steam_tickets_copy(t,bytes,&n)&&n==2560);
    assert(av_steam_tickets_decide(t,1)&&!f.count&&t->active==1);
    f.next=2;assert(av_steam_tickets_begin(t));callback(t,2,1);
    assert(av_steam_tickets_decide(t,0)&&f.count==1&&f.cancelled[0]==2&&t->active==1);
    f.next=3;assert(av_steam_tickets_begin(t));callback(t,2,1);assert(t->state==AV_STEAM_WAITING);
    uint32_t payload[2]={3,1};t->callback.vtable->result(&t->callback,payload,0,0);
    assert(av_steam_tickets_decide(t,1)&&f.count==2&&f.cancelled[1]==1&&t->active==3);
    assert(!av_steam_tickets_copy(t,bytes,&n)&&!n);
    f.next=4;assert(av_steam_tickets_begin(t));t->started=GetTickCount()-15000;
    assert(av_steam_tickets_poll(t)==AV_STEAM_FAILED);callback(t,4,1);assert(t->state==AV_STEAM_FAILED);
    assert(!av_steam_tickets_decide(t,1)&&av_steam_tickets_decide(t,0)&&f.cancelled[2]==4&&t->active==3);
    f.next=5;f.size=2561;assert(!av_steam_tickets_begin(t)&&t->state==AV_STEAM_FAILED);
    assert(av_steam_tickets_decide(t,0)&&f.cancelled[3]==5);
    f.next=3;f.size=32;assert(!av_steam_tickets_begin(t)&&av_steam_tickets_decide(t,0)&&f.count==4&&t->active==3);
    f.next=6;assert(av_steam_tickets_begin(t));payload[0]=6;t->callback.vtable->result(&t->callback,payload,1,0);
    assert(!av_steam_tickets_decide(t,1)&&av_steam_tickets_decide(t,0)&&f.cancelled[4]==6);
    f.online=0;assert(!av_steam_tickets_begin(t));f.online=1;
    f.next=7;assert(av_steam_tickets_begin(t));assert(av_steam_tickets_detach(t));
    assert(f.count==7&&f.cancelled[5]==7&&f.cancelled[6]==3);
    assert(!av_steam_tickets_attach(L"C:\\missing",NULL));
    puts("PASS in-process Steam ticket broker: callback ABI, owner thread, bounds, stale callbacks, timeout and exact handle lifetime");return 0;
}
