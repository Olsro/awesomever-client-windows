/* Scheduler/mailbox tests with isolated injected dependencies. Real native
 * session + HTTPS + Steam are covered separately by the runtime probe. */
#include "native_runtime.c"
#include <assert.h>
#include <stdio.h>
static DWORD sdk_thread,network_thread;
static HANDLE network_entered,network_release;
static volatile LONG block_network,finishing,completions,decisions,detached;
static int fake_ticket_state,transport_stopped;
static int test_session,test_broker;
static int64_t initial_time;
static volatile LONG maximum_completions=3;
static uint64_t test_platform=1;
static volatile LONG rebinds,created_sessions,recovery_pending,lease_pending,suspended;
uint64_t av_steam_tickets_platform_id(AvSteamTickets *t){(void)t;assert(GetCurrentThreadId()==sdk_thread);return test_platform;}
AvSteamTickets *av_steam_tickets_attach(const wchar_t *p,HMODULE m){(void)p;(void)m;assert(GetCurrentThreadId()==sdk_thread);return (AvSteamTickets *)&test_broker;}
int av_steam_tickets_begin(AvSteamTickets *t){(void)t;assert(GetCurrentThreadId()==sdk_thread);fake_ticket_state=AV_STEAM_READY;return 1;}
int av_steam_tickets_poll(AvSteamTickets *t){(void)t;assert(GetCurrentThreadId()==sdk_thread);return fake_ticket_state;}
int av_steam_tickets_copy(AvSteamTickets *t,unsigned char out[AV_STEAM_TICKET_CAPACITY],uint32_t *n){(void)t;assert(GetCurrentThreadId()==sdk_thread);memset(out,0x44,32);*n=32;return 1;}
int av_steam_tickets_decide(AvSteamTickets *t,int accepted){(void)t;assert(GetCurrentThreadId()==sdk_thread&&accepted);fake_ticket_state=AV_STEAM_IDLE;InterlockedIncrement(&decisions);return 1;}
int av_steam_tickets_detach(AvSteamTickets *t){(void)t;assert(GetCurrentThreadId()==sdk_thread);InterlockedIncrement(&detached);return 1;}
AvNativeSession *av_session_new(int64_t now){assert(now>0&&GetCurrentThreadId()!=sdk_thread);network_thread=GetCurrentThreadId();initial_time=now;created_sessions++;return (AvNativeSession *)&test_session;}
void av_session_free(AvNativeSession *s){(void)s;assert(GetCurrentThreadId()==network_thread);}
int av_session_rebind(AvNativeSession *s,int64_t now){(void)s;(void)now;assert(GetCurrentThreadId()==network_thread);rebinds++;suspended=1;recovery_pending=completions>0;return 1;}
int av_session_begin(AvNativeSession *s,int64_t now,AvSessionRequest *out){(void)s;(void)now;assert(GetCurrentThreadId()==network_thread);if(completions>=maximum_completions&&!recovery_pending&&!lease_pending)return 0;out->sequence=(uint64_t)completions+1;out->operation=recovery_pending?AV_AUTH_RECOVER:lease_pending?AV_AUTH_RENEW:completions==0?AV_AUTH_BOOTSTRAP:completions==1?AV_AUTH_RENEW:AV_AUTH_STATUS;return 1;}
int av_session_needs_ticket(enum AvAuthOperation op){return op!=AV_AUTH_STATUS;}
int av_session_complete(AvNativeSession *s,const AvSessionRequest *q,int result,long code,const AvAuthReply *reply,int64_t now){(void)s;(void)reply;(void)now;assert(GetCurrentThreadId()==network_thread&&result==AV_AUTH_OK&&code==200);if(q->operation==AV_AUTH_RECOVER){recovery_pending=0;lease_pending=1;suspended=1;}if(q->operation==AV_AUTH_RENEW){lease_pending=0;suspended=0;}InterlockedIncrement(&completions);return 1;}
AvSessionSnapshot av_session_snapshot(const AvNativeSession *s,int64_t now){(void)s;(void)now;assert(GetCurrentThreadId()==network_thread);AvSessionSnapshot v={0};v.admission_ready=completions>=2&&!suspended;v.initialized=1;v.generation=1;v.lease_expires=initial_time+60000;v.certificate_expires=initial_time+120000;return v;}
int av_session_credentials(AvNativeSession *s,int64_t now,char cert[AV_NATIVE_PEM_CAPACITY],char key[AV_NATIVE_PEM_CAPACITY],char player[44]){(void)s;(void)now;assert(GetCurrentThreadId()==network_thread);memset(cert,0,AV_NATIVE_PEM_CAPACITY);memset(key,0,AV_NATIVE_PEM_CAPACITY);memset(player,0,44);if(completions<2||suspended)return 0;strcpy(cert,"certificate");strcpy(key,"private");strcpy(player,"player");return 1;}
void av_auth_clear(void *p,size_t n){SecureZeroMemory(p,n);}
int av_auth_transport_start(void){return 1;}
void av_auth_transport_stop(void){assert(GetCurrentThreadId()==network_thread);transport_stopped++;}
void av_auth_transport_thread_stop(void){}
static volatile LONG64 server_skew,shifted_total;static volatile LONG64 offsets_seen[8];static volatile LONG offset_calls;
void av_session_shift(AvNativeSession *s,int64_t delta){(void)s;assert(GetCurrentThreadId()==network_thread&&delta);InterlockedExchangeAdd64(&shifted_total,delta);}
int64_t av_auth_system_ms(void){FILETIME ft;ULARGE_INTEGER v;GetSystemTimeAsFileTime(&ft);v.LowPart=ft.dwLowDateTime;v.HighPart=ft.dwHighDateTime;return (int64_t)(v.QuadPart/10000)-INT64_C(11644473600000);}
int av_auth_exchange_dated(const AvAuthTransport *c,enum AvAuthOperation op,const unsigned char *ticket,size_t n,const char *csr,const char *key,const char *fp,AvAuthReply *reply,long *status,int64_t offset,int64_t *date){
    (void)c;(void)csr;(void)key;(void)fp;(void)reply;
    assert(GetCurrentThreadId()==network_thread);
    LONG call=InterlockedIncrement(&offset_calls);if(call<=8)offsets_seen[call-1]=offset;
    *date=server_skew?(av_auth_system_ms()+server_skew)/1000*1000:0;
    if(op!=AV_AUTH_STATUS)assert(n==32&&ticket[0]==0x44);else assert(!n);
    SetEvent(network_entered);if(block_network)assert(WaitForSingleObject(network_release,5000)==WAIT_OBJECT_0);
    *status=200;return AV_AUTH_OK;
}
static DWORD WINAPI reader(LPVOID argument) {
    AvNativeRuntime *r=argument;
    assert(!av_runtime_tick(r)&&!av_runtime_stop(r)&&!av_runtime_destroy(r)&&!av_runtime_pause(r)&&!av_runtime_resume(r,L"fixture",NULL));
    while(!finishing) {
        char cert[AV_NATIVE_PEM_CAPACITY],key[AV_NATIVE_PEM_CAPACITY],player[44];
        memset(cert,1,sizeof(cert));memset(key,1,sizeof(key));memset(player,1,sizeof(player));
        if(av_runtime_credentials(r,cert,key,player))assert(!strcmp(cert,"certificate")&&!strcmp(key,"private")&&!strcmp(player,"player"));
        else {for(size_t i=0;i<sizeof(key);i++)assert(!key[i]&&!cert[i]);for(size_t i=0;i<sizeof(player);i++)assert(!player[i]);}
        SecureZeroMemory(key,sizeof(key));Sleep(1);
    }
    return 0;
}
static void reset(void){completions=decisions=detached=finishing=block_network=0;rebinds=created_sessions=recovery_pending=lease_pending=suspended=0;test_platform=1;fake_ticket_state=AV_STEAM_IDLE;ResetEvent(network_entered);ResetEvent(network_release);}
static void pump_until(AvNativeRuntime *r,LONG count){DWORD start=GetTickCount();while(completions<count){assert(GetTickCount()-start<5000&&av_runtime_tick(r));Sleep(1);}for(int i=0;i<5;i++){assert(av_runtime_tick(r));Sleep(1);}}
static void finish(AvNativeRuntime *r){assert(av_runtime_stop(r));DWORD start=GetTickCount();while(!av_runtime_destroy(r)){assert(GetTickCount()-start<5000);Sleep(1);}}
int main(void) {
    sdk_thread=GetCurrentThreadId();network_entered=CreateEventW(NULL,TRUE,FALSE,NULL);network_release=CreateEventW(NULL,TRUE,FALSE,NULL);assert(network_entered&&network_release);
    AvAuthTransport config={"https://example.invalid","public fixture authority","public fixture pin"};reset();
    AvNativeRuntime *r=av_runtime_start(L"fixture",NULL,&config);assert(r&&!av_runtime_start(L"fixture",NULL,&config));
    HANDLE readers[4];for(int i=0;i<4;i++){readers[i]=CreateThread(NULL,0,reader,r,0,NULL);assert(readers[i]);}
    DWORD start=GetTickCount();while(av_runtime_snapshot(r).completed<3&&GetTickCount()-start<5000){assert(av_runtime_tick(r));Sleep(1);}
    assert(av_runtime_snapshot(r).completed==3&&decisions==2&&av_runtime_snapshot(r).session.admission_ready);
    uint64_t first_epoch=av_runtime_admission_epoch(r,1),bound_epoch=0;
    assert(first_epoch&&av_runtime_platform_id(r)==1&&!av_runtime_admission_epoch(r,2));
    char bound_cert[AV_NATIVE_PEM_CAPACITY],bound_key[AV_NATIVE_PEM_CAPACITY],bound_player[44];
    assert(!av_runtime_bound_credentials(r,2,bound_cert,bound_key,bound_player,&bound_epoch)&&!bound_epoch);
    assert(av_runtime_bound_credentials(r,1,bound_cert,bound_key,bound_player,&bound_epoch)&&bound_epoch==first_epoch);
    SecureZeroMemory(bound_key,sizeof(bound_key));
    /* A monotonic deadline independently expires copies even if wall time
     * moves backward; reads must not resurrect a previously cleared cache. */
    EnterCriticalSection(&r->lock);r->valid_until=GetTickCount64();r->lease_tick=r->valid_until;LeaveCriticalSection(&r->lock);
    assert(!av_runtime_snapshot(r).session.admission_ready);
    InterlockedExchange(&maximum_completions,4);start=GetTickCount();
    while(av_runtime_snapshot(r).completed<4&&GetTickCount()-start<5000){av_runtime_tick(r);Sleep(1);}
    assert(av_runtime_snapshot(r).completed==4&&!av_runtime_snapshot(r).session.admission_ready);
    assert(av_runtime_stop(r));InterlockedExchange(&finishing,1);
    assert(WaitForMultipleObjects(4,readers,TRUE,5000)==WAIT_OBJECT_0);for(int i=0;i<4;i++)CloseHandle(readers[i]);
    start=GetTickCount();while(!av_runtime_destroy(r)){assert(GetTickCount()-start<5000);Sleep(1);}assert(detached==1&&transport_stopped==1);
    reset();block_network=1;r=av_runtime_start(L"fixture",NULL,&config);assert(r);
    assert(r->epoch!=first_epoch);
    start=GetTickCount();while(WaitForSingleObject(network_entered,0)!=WAIT_OBJECT_0){assert(GetTickCount()-start<5000);av_runtime_tick(r);Sleep(1);}
    assert(av_runtime_stop(r)&&detached==1&&!av_runtime_destroy(r)&&!av_runtime_snapshot(r).session.admission_ready);
    SetEvent(network_release);start=GetTickCount();while(!av_runtime_destroy(r)){assert(GetTickCount()-start<5000);Sleep(1);}
    assert(completions==0&&decisions==0&&detached==1&&transport_stopped==2);
    /* Pending bootstrap may have been issued on the server before teardown.
     * Retain its validated identity metadata, never its old admission or SDK
     * decision; recover with a fresh ticket from the rebound account. */
    reset();block_network=1;maximum_completions=3;r=av_runtime_start(L"fixture",NULL,&config);assert(r);
    start=GetTickCount();while(WaitForSingleObject(network_entered,0)!=WAIT_OBJECT_0){assert(GetTickCount()-start<5000);av_runtime_tick(r);Sleep(1);}
    assert(av_runtime_pause(r)&&av_runtime_pause(r)&&detached==1&&av_runtime_snapshot(r).paused);
    test_platform=2;assert(av_runtime_resume(r,L"fixture",NULL)==AV_RUNTIME_DIFFERENT_ACCOUNT&&detached==2&&av_runtime_snapshot(r).paused);
    test_platform=1;assert(av_runtime_resume(r,L"fixture",NULL)==AV_RUNTIME_RESUMED);
    assert(!av_runtime_snapshot(r).session.admission_ready&&av_runtime_snapshot(r).completed==0);
    block_network=0;SetEvent(network_release);pump_until(r,3);
    assert(rebinds==1&&created_sessions==1&&decisions==2&&av_runtime_snapshot(r).completed==2&&av_runtime_snapshot(r).session.admission_ready);
    finish(r);assert(detached==3);
    /* A status response after pause/resume cannot republish the old lease. */
    reset();maximum_completions=2;r=av_runtime_start(L"fixture",NULL,&config);assert(r);pump_until(r,2);
    assert(av_runtime_snapshot(r).session.admission_ready);ResetEvent(network_entered);block_network=1;maximum_completions=3;
    start=GetTickCount();while(WaitForSingleObject(network_entered,0)!=WAIT_OBJECT_0){assert(GetTickCount()-start<5000);av_runtime_tick(r);Sleep(1);}
    assert(av_runtime_pause(r)&&!av_runtime_snapshot(r).session.admission_ready&&detached==1);
    char cert[AV_NATIVE_PEM_CAPACITY],key[AV_NATIVE_PEM_CAPACITY],player[44];
    assert(!av_runtime_credentials(r,cert,key,player));for(unsigned i=0;i<sizeof(key);i++)assert(!key[i]&&!cert[i]);
    assert(av_runtime_resume(r,L"fixture",NULL)==AV_RUNTIME_RESUMED);block_network=0;SetEvent(network_release);pump_until(r,5);
    assert(rebinds==1&&created_sessions==1&&av_runtime_snapshot(r).completed==4&&decisions==4&&av_runtime_snapshot(r).session.admission_ready);
    finish(r);
    /* Pause while the worker awaits a Steam ticket; no network has started. */
    reset();maximum_completions=2;r=av_runtime_start(L"fixture",NULL,&config);assert(r);
    start=GetTickCount();for(;;){EnterCriticalSection(&r->lock);int pending=r->mail==MAIL_REQUEST;LeaveCriticalSection(&r->lock);if(pending)break;assert(GetTickCount()-start<5000);Sleep(1);}
    assert(av_runtime_pause(r)&&av_runtime_resume(r,L"fixture",NULL)==AV_RUNTIME_RESUMED);pump_until(r,2);
    assert(rebinds==1&&created_sessions==1&&decisions==2);finish(r);
    /* The server's Date corrects the runtime clock once, shifts the session by
     * the same amount and is forwarded to later TLS checks; one-second Date
     * noise never causes another correction. */
    reset();maximum_completions=3;offset_calls=0;shifted_total=0;server_skew=INT64_C(3600000);
    r=av_runtime_start(L"fixture",NULL,&config);assert(r);pump_until(r,3);
    assert(shifted_total>3597000&&shifted_total<3603000&&clock_offset==shifted_total);
    assert(offset_calls==3&&offsets_seen[0]==0&&offsets_seen[1]==shifted_total&&offsets_seen[2]==shifted_total);
    finish(r);server_skew=0;
    CloseHandle(network_entered);CloseHandle(network_release);
    puts("PASS native runtime: SDK/worker ownership, concurrent readers, monotonic expiry, asynchronous stop, pause during ticket wait/bootstrap/status, stale admission fence, same-session rebind, account mismatch and server clock correction");return 0;
}
