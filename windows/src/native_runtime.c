/* AwesomEver module: the background worker that keeps the login alive: it renews the certificate on schedule and reacts when Steam or the server changes the connection.
 */
#include "native_runtime.h"
#include <string.h>
enum {MAIL_IDLE,MAIL_REQUEST,MAIL_ACQUIRING,MAIL_READY,MAIL_DECISION};
struct AvNativeRuntime {
    DWORD owner;
    CRITICAL_SECTION lock;
    HANDLE stop,wake,worker;
    AvSteamTickets *steam;
    uint64_t platform_id,epoch;
    int online;
    char origin[1001],authority[AV_NATIVE_PEM_CAPACITY],pin[53];
    int stopping,mail,accepted;
    unsigned char ticket[AV_STEAM_TICKET_CAPACITY];uint32_t ticket_size;
    AvRuntimeSnapshot snapshot;
    char certificate[AV_NATIVE_PEM_CAPACITY],key[AV_NATIVE_PEM_CAPACITY],player_key[44];
    ULONGLONG valid_until,lease_tick,certificate_tick;
    int64_t lease_value,certificate_value;
};
static volatile LONG runtime_claimed;
/* Lifecycle is serialized by runtime_claimed and the SDK owner thread. Zero
 * is reserved, including after exhaustion; never reuse an earlier binding. */
static uint64_t next_epoch=1;
/* Server clock minus the PC clock, learned from authenticated HTTP Date
 * headers. A wrong PC date otherwise rejects issued certificates and leases
 * without any visible error. Written only by the worker. */
static volatile LONG64 clock_offset;
static int64_t now_ms(void) {
    return av_auth_system_ms()+InterlockedCompareExchange64(&clock_offset,0,0);
}
/* Date is written when the reply starts (after any slow Steam check) and has
 * one-second resolution; ignore differences below that noise. */
#define CLOCK_TOLERANCE_MS 2000
static int64_t observe_server_date(int64_t server_date,int64_t received) {
    if(server_date<=0||received<=0)return 0;
    int64_t measured=server_date+500-received,current=InterlockedCompareExchange64(&clock_offset,0,0);
    int64_t delta=measured-current;
    if(delta>-CLOCK_TOLERANCE_MS&&delta<CLOCK_TOLERANCE_MS)return 0;
    InterlockedExchange64(&clock_offset,measured);return delta;
}
int av_runtime_server_seconds(int64_t *seconds) {
    int64_t offset=InterlockedCompareExchange64(&clock_offset,0,0);
    if(!seconds||!offset)return 0;
    *seconds=(av_auth_system_ms()+offset)/1000;return 1;
}
static int copy_string(char *out,size_t capacity,const char *in) {
    if(!in)return 0;
    size_t i;for(i=0;i<capacity&&in[i];i++){}
    if(i==capacity)return 0;
    memcpy(out,in,i+1);return 1;
}
static void clear_credentials(AvNativeRuntime *r) {
    SecureZeroMemory(r->certificate,sizeof(r->certificate));SecureZeroMemory(r->key,sizeof(r->key));
    SecureZeroMemory(r->player_key,sizeof(r->player_key));r->valid_until=0;r->snapshot.session.admission_ready=0;
}
static int available(AvNativeRuntime *r) {
    int64_t now=now_ms();return !r->stopping&&r->online&&r->snapshot.session.admission_ready&&
        GetTickCount64()<r->valid_until&&now<r->snapshot.session.lease_expires&&now<r->snapshot.session.certificate_expires;
}
static void publish(AvNativeRuntime *r,AvNativeSession *session,uint64_t epoch,int operation,int result,long status) {
    /* Crypto/export outside the reader lock. Only bounded memory copies run
     * while TLS/Ladder readers are excluded. */
    char cert[AV_NATIVE_PEM_CAPACITY],key[AV_NATIVE_PEM_CAPACITY],player[44];
    int64_t now=now_ms();AvSessionSnapshot snapshot=av_session_snapshot(session,now);
    int ready=av_session_credentials(session,now,cert,key,player);
    ULONGLONG tick=GetTickCount64();
    EnterCriticalSection(&r->lock);
    if(r->epoch!=epoch||!r->online||r->stopping)goto unlock;
    clear_credentials(r);r->snapshot.session=snapshot;r->snapshot.completed++;
    r->snapshot.operation=operation;r->snapshot.result=result;r->snapshot.http_status=status;
    if(!r->stopping&&ready) {
        /* Status observations and transient failures must not reset elapsed
         * time after a backward wall-clock adjustment. Only a newly verified
         * lease/certificate deadline supplies a new monotonic bound. */
        if(r->lease_value!=snapshot.lease_expires){r->lease_value=snapshot.lease_expires;r->lease_tick=tick+(ULONGLONG)(snapshot.lease_expires-now);}
        if(r->certificate_value!=snapshot.certificate_expires){r->certificate_value=snapshot.certificate_expires;r->certificate_tick=tick+(ULONGLONG)(snapshot.certificate_expires-now);}
        r->valid_until=r->lease_tick<r->certificate_tick?r->lease_tick:r->certificate_tick;
        if(tick<r->valid_until) {
            memcpy(r->certificate,cert,sizeof(cert));memcpy(r->key,key,sizeof(key));memcpy(r->player_key,player,sizeof(player));
        } else clear_credentials(r);
    } else r->snapshot.session.admission_ready=0;
unlock:
    LeaveCriticalSection(&r->lock);
    SecureZeroMemory(cert,sizeof(cert));SecureZeroMemory(key,sizeof(key));SecureZeroMemory(player,sizeof(player));
}
static int wait_mail(AvNativeRuntime *r,int phase,uint64_t epoch) {
    HANDLE events[2]={r->stop,r->wake};
    for(;;) {
        EnterCriticalSection(&r->lock);int stopped=r->stopping,matched=r->mail==phase,stale=r->epoch!=epoch||!r->online;LeaveCriticalSection(&r->lock);
        if(stopped)return 0;
        if(stale)return -1;
        if(matched)return 1;
        DWORD result=WaitForMultipleObjects(2,events,FALSE,INFINITE);
        if(result!=WAIT_OBJECT_0+1)return 0;
    }
}
static DWORD WINAPI worker_main(LPVOID argument) {
    AvNativeRuntime *r=argument;AvNativeSession *session=NULL;int transport=av_auth_transport_start();
    AvSessionRequest request;AvAuthReply reply;unsigned char ticket[AV_STEAM_TICKET_CAPACITY];
    ZeroMemory(&request,sizeof(request));ZeroMemory(&reply,sizeof(reply));ZeroMemory(ticket,sizeof(ticket));
    if(!transport||(session=av_session_new(now_ms()))==NULL)goto done;
    uint64_t observed_epoch=0;
    while(WaitForSingleObject(r->stop,0)==WAIT_TIMEOUT) {
        EnterCriticalSection(&r->lock);uint64_t epoch=r->epoch;int online=r->online;LeaveCriticalSection(&r->lock);
        if(observed_epoch!=epoch) {
            if(observed_epoch&&!av_session_rebind(session,now_ms()))break;
            observed_epoch=epoch;
        }
        if(!online) {
            HANDLE events[2]={r->stop,r->wake};
            if(WaitForMultipleObjects(2,events,FALSE,INFINITE)!=WAIT_OBJECT_0+1)break;
            continue;
        }
        if(!av_session_begin(session,now_ms(),&request)) {
            if(WaitForSingleObject(r->stop,100)!=WAIT_TIMEOUT)break;
            continue;
        }
        uint32_t length=0;int needs_ticket=av_session_needs_ticket(request.operation);
        if(needs_ticket) {
            EnterCriticalSection(&r->lock);
            int current=r->epoch==epoch&&r->online&&!r->stopping;
            if(current)r->mail=MAIL_REQUEST;
            LeaveCriticalSection(&r->lock);
            if(!current)goto next;
            int waited=wait_mail(r,MAIL_READY,epoch);if(!waited)break;if(waited<0)goto next;
            EnterCriticalSection(&r->lock);
            current=r->epoch==epoch&&r->online&&!r->stopping;
            if(current){length=r->ticket_size;memcpy(ticket,r->ticket,length);}
            SecureZeroMemory(r->ticket,sizeof(r->ticket));r->ticket_size=0;LeaveCriticalSection(&r->lock);
            if(!current)goto next;
        }
        AvAuthTransport config={r->origin,r->authority,r->pin};long status=0;int64_t server_date=0;
        int result=needs_ticket&&!length?AV_AUTH_NETWORK:av_auth_exchange_dated(&config,request.operation,
            ticket,length,request.csr,request.player_key,request.fingerprint,&reply,&status,
            InterlockedCompareExchange64(&clock_offset,0,0),&server_date);
        SecureZeroMemory(ticket,sizeof(ticket));
        int64_t shifted=observe_server_date(server_date,av_auth_system_ms());
        if(shifted)av_session_shift(session,shifted);
        if(WaitForSingleObject(r->stop,0)!=WAIT_TIMEOUT)break;
        /* A signed issuance already in flight may carry the only copy of our
         * server player credential. Validate/retain that identity metadata,
         * but the epoch fence prevents ANY admission or SDK commit after a
         * pause. The next iteration requires fresh Steam recovery. */
        int accepted=av_session_complete(session,&request,result,status,&reply,now_ms());
        publish(r,session,epoch,request.operation,result,status);
        if(needs_ticket) {
            EnterCriticalSection(&r->lock);
            int current=r->epoch==epoch&&r->online&&!r->stopping;
            if(current){r->accepted=accepted;r->mail=MAIL_DECISION;}
            LeaveCriticalSection(&r->lock);
            if(current&&!wait_mail(r,MAIL_IDLE,epoch))break;
        }
next:
        av_auth_clear(&request,sizeof(request));av_auth_clear(&reply,sizeof(reply));SecureZeroMemory(ticket,sizeof(ticket));
    }
done:
    av_auth_clear(&request,sizeof(request));av_auth_clear(&reply,sizeof(reply));SecureZeroMemory(ticket,sizeof(ticket));
    av_session_free(session);if(transport)av_auth_transport_stop();else av_auth_transport_thread_stop();
    EnterCriticalSection(&r->lock);r->stopping=1;r->snapshot.stopped=1;clear_credentials(r);LeaveCriticalSection(&r->lock);
    return 0;
}
AvNativeRuntime *av_runtime_start(const wchar_t *directory,HMODULE steam,const AvAuthTransport *config) {
    if(!config||InterlockedCompareExchange(&runtime_claimed,1,0))return NULL;
    AvNativeRuntime *r=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*r));
    if(!r){InterlockedExchange(&runtime_claimed,0);return NULL;}
    r->owner=GetCurrentThreadId();InitializeCriticalSection(&r->lock);
    if(!copy_string(r->origin,sizeof(r->origin),config->origin)||!copy_string(r->authority,sizeof(r->authority),config->server_authority_pem)||
       !copy_string(r->pin,sizeof(r->pin),config->server_public_key_pin))goto fail;
    r->stop=CreateEventW(NULL,TRUE,FALSE,NULL);r->wake=CreateEventW(NULL,FALSE,FALSE,NULL);
    if(!r->stop||!r->wake||(r->steam=av_steam_tickets_attach(directory,steam))==NULL)goto fail;
    r->platform_id=av_steam_tickets_platform_id(r->steam);if(!r->platform_id)goto fail;
    if(!next_epoch)goto fail;
    r->online=1;r->epoch=next_epoch++;
    r->worker=CreateThread(NULL,0,worker_main,r,0,NULL);if(!r->worker)goto fail;
    return r;
fail:
    av_runtime_stop(r);av_runtime_destroy(r);return NULL;
}
int av_runtime_tick(AvNativeRuntime *r) {
    if(!r||GetCurrentThreadId()!=r->owner)return 0;
    EnterCriticalSection(&r->lock);int stopped=r->stopping,online=r->online,phase=r->mail,accepted=r->accepted;LeaveCriticalSection(&r->lock);
    if(stopped)return 0;
    if(!online)return 1;
    if(phase==MAIL_DECISION) {
        int state=av_steam_tickets_poll(r->steam);
        if(state!=AV_STEAM_IDLE&&!av_steam_tickets_decide(r->steam,accepted)){av_runtime_stop(r);return 0;}
        EnterCriticalSection(&r->lock);r->mail=MAIL_IDLE;LeaveCriticalSection(&r->lock);SetEvent(r->wake);
    } else if(phase==MAIL_REQUEST||phase==MAIL_ACQUIRING) {
        int started=phase==MAIL_REQUEST?av_steam_tickets_begin(r->steam):1;
        int state=av_steam_tickets_poll(r->steam);
        unsigned char ticket[AV_STEAM_TICKET_CAPACITY];uint32_t length=0;ZeroMemory(ticket,sizeof(ticket));
        int ready=started&&state==AV_STEAM_READY&&av_steam_tickets_copy(r->steam,ticket,&length);
        EnterCriticalSection(&r->lock);
        if(ready||!started||state==AV_STEAM_FAILED) {
            memcpy(r->ticket,ticket,length);r->ticket_size=length;r->mail=MAIL_READY;
        } else r->mail=MAIL_ACQUIRING;
        LeaveCriticalSection(&r->lock);SecureZeroMemory(ticket,sizeof(ticket));SetEvent(r->wake);
    }
    return 1;
}
int av_runtime_pause(AvNativeRuntime *r) {
    if(!r||GetCurrentThreadId()!=r->owner)return 0;
    EnterCriticalSection(&r->lock);
    if(r->stopping){LeaveCriticalSection(&r->lock);return 0;}
    if(r->online) {
        if(!next_epoch){LeaveCriticalSection(&r->lock);av_runtime_stop(r);return 0;}
        r->epoch=next_epoch++;r->online=0;r->snapshot.paused=1;r->mail=MAIL_IDLE;r->accepted=0;
        clear_credentials(r);SecureZeroMemory(r->ticket,sizeof(r->ticket));r->ticket_size=0;
    }
    LeaveCriticalSection(&r->lock);
    if(r->steam){av_steam_tickets_detach(r->steam);r->steam=NULL;}
    SetEvent(r->wake);return 1;
}
int av_runtime_resume(AvNativeRuntime *r,const wchar_t *directory,HMODULE steam) {
    if(!r||GetCurrentThreadId()!=r->owner)return AV_RUNTIME_RETRY;
    EnterCriticalSection(&r->lock);int stopped=r->stopping,online=r->online;LeaveCriticalSection(&r->lock);
    if(stopped)return AV_RUNTIME_RETRY;
    if(online)return AV_RUNTIME_RESUMED;
    AvSteamTickets *broker=av_steam_tickets_attach(directory,steam);if(!broker)return AV_RUNTIME_RETRY;
    if(av_steam_tickets_platform_id(broker)!=r->platform_id) {
        av_steam_tickets_detach(broker);return AV_RUNTIME_DIFFERENT_ACCOUNT;
    }
    r->steam=broker;
    EnterCriticalSection(&r->lock);r->online=1;r->snapshot.paused=0;LeaveCriticalSection(&r->lock);
    SetEvent(r->wake);return AV_RUNTIME_RESUMED;
}
AvRuntimeSnapshot av_runtime_snapshot(AvNativeRuntime *r) {
    AvRuntimeSnapshot snapshot={0};if(!r){snapshot.stopped=1;return snapshot;}
    EnterCriticalSection(&r->lock);if(!available(r))clear_credentials(r);snapshot=r->snapshot;LeaveCriticalSection(&r->lock);return snapshot;
}
int av_runtime_bound_credentials(AvNativeRuntime *r,uint64_t expected,char cert[AV_NATIVE_PEM_CAPACITY],char key[AV_NATIVE_PEM_CAPACITY],char player[44],uint64_t *epoch) {
    if(epoch)*epoch=0;
    if(cert)SecureZeroMemory(cert,AV_NATIVE_PEM_CAPACITY);
    if(key)SecureZeroMemory(key,AV_NATIVE_PEM_CAPACITY);
    if(player)SecureZeroMemory(player,44);
    if(!r||!cert||!key||!player)return 0;
    EnterCriticalSection(&r->lock);int ready=available(r)&&(!expected||r->platform_id==expected);
    if(ready){memcpy(cert,r->certificate,AV_NATIVE_PEM_CAPACITY);memcpy(key,r->key,AV_NATIVE_PEM_CAPACITY);memcpy(player,r->player_key,44);}
    else if(!available(r))clear_credentials(r);
    if(ready&&epoch)*epoch=r->epoch;
    LeaveCriticalSection(&r->lock);return ready;
}
int av_runtime_credentials(AvNativeRuntime *r,char cert[AV_NATIVE_PEM_CAPACITY],char key[AV_NATIVE_PEM_CAPACITY],char player[44]) {
    return av_runtime_bound_credentials(r,0,cert,key,player,NULL);
}
uint64_t av_runtime_platform_id(AvNativeRuntime *r){return r?r->platform_id:0;}
uint64_t av_runtime_admission_epoch(AvNativeRuntime *r,uint64_t expected) {
    if(!r||!expected)return 0;
    EnterCriticalSection(&r->lock);uint64_t epoch=available(r)&&r->platform_id==expected?r->epoch:0;
    LeaveCriticalSection(&r->lock);return epoch;
}
int av_runtime_stop(AvNativeRuntime *r) {
    if(!r||GetCurrentThreadId()!=r->owner)return 0;
    EnterCriticalSection(&r->lock);r->stopping=1;clear_credentials(r);SecureZeroMemory(r->ticket,sizeof(r->ticket));r->ticket_size=0;
    LeaveCriticalSection(&r->lock);if(r->stop)SetEvent(r->stop);
    /* The worker owns only a ticket byte copy. Cancel/unregister while the
     * game's SDK is still initialized, without waiting for HTTPS to finish. */
    if(r->steam){av_steam_tickets_detach(r->steam);r->steam=NULL;}
    return 1;
}
int av_runtime_destroy(AvNativeRuntime *r) {
    if(!r)return 1;
    if(GetCurrentThreadId()!=r->owner)return 0;
    EnterCriticalSection(&r->lock);int stopping=r->stopping;LeaveCriticalSection(&r->lock);
    if(!stopping||(r->worker&&WaitForSingleObject(r->worker,0)!=WAIT_OBJECT_0))return 0;
    if(r->steam)av_steam_tickets_detach(r->steam);
    if(r->worker)CloseHandle(r->worker);
    if(r->stop)CloseHandle(r->stop);
    if(r->wake)CloseHandle(r->wake);
    DeleteCriticalSection(&r->lock);SecureZeroMemory(r,sizeof(*r));HeapFree(GetProcessHeap(),0,r);
    InterlockedExchange(&runtime_claimed,0);return 1;
}
