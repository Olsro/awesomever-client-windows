/* AwesomEver module: writes ranking data into the game's own memory slots so its UI displays the private Ladder.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#define AV_NATIVE_DELIVERY_DLL
#include "ladder_native_delivery.h"
#include "ladder_selection.h"
#include "ladder_image_guard.h"
#include "ladder_owned_image.h"
#include "memory_resident.h"
#include <windows.h>
#include <wincrypt.h>
#include <string.h>

#if !defined(__i386__)
#error Native delivery is exclusively for the owned 32-bit client.
#endif
#define LEASES 32
#define MAX_TICKETS 512
/* Read-only diagnostic: schema, last open stage. Never contains identities or addresses. */
__declspec(dllexport) volatile uint32_t av_ladder_delivery_startup_diagnostic[2]={1,0};
__declspec(dllexport) volatile uint32_t av_ladder_context_diagnostic[2]={1,0};
static int context_refused(uint32_t reason) {av_ladder_context_diagnostic[1]=reason;return 0;}
#define OPEN_STAGE(value) (av_ladder_delivery_startup_diagnostic[1]=(value))
typedef struct {
    uint64_t lease; uint32_t ticket_id; void *ticket;
    AvLadderRequest request;
    AvLadderSelection *selection;size_t selection_bytes;
} Lease;
struct AvNativeDelivery {
    DWORD thread; int frame_claimed; uintptr_t image; uint64_t own_id,next_lease;
    void *ranking,*manager; const uint32_t *table;
    Lease leases[LEASES]; AvNativeLadderView view; int static_isolation;
};
typedef struct { uintptr_t begin,end; int writable; } AccessRange;
static int accessible_range(const void *pointer,size_t length,int writable,AccessRange *cache) {
    uintptr_t position=(uintptr_t)pointer,end=position+length;
    if(position<0x10000 || end<position || end>UINT32_MAX) return 0;
    if(av_pages_resident(position,end,writable)) return 1;
    while(position<end) {
        MEMORY_BASIC_INFORMATION info; uintptr_t next; DWORD protection;
        if(cache && position>=cache->begin && position<cache->end && (!writable || cache->writable)) {
            position=cache->end<end?cache->end:end;continue;
        }
        if(!VirtualQuery((const void *)position,&info,sizeof(info)) || info.State!=MEM_COMMIT ||
           (info.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return 0;
        protection=info.Protect&0xff;
        if(protection!=PAGE_READONLY && protection!=PAGE_READWRITE && protection!=PAGE_WRITECOPY &&
           protection!=PAGE_EXECUTE_READ && protection!=PAGE_EXECUTE_READWRITE && protection!=PAGE_EXECUTE_WRITECOPY) return 0;
        if(writable && protection!=PAGE_READWRITE && protection!=PAGE_WRITECOPY &&
           protection!=PAGE_EXECUTE_READWRITE && protection!=PAGE_EXECUTE_WRITECOPY) return 0;
        next=(uintptr_t)info.BaseAddress+info.RegionSize;
        if(next<=position) return 0;
        if(cache) {
            cache->begin=(uintptr_t)info.BaseAddress;cache->end=next;
            cache->writable=protection==PAGE_READWRITE || protection==PAGE_WRITECOPY ||
                protection==PAGE_EXECUTE_READWRITE || protection==PAGE_EXECUTE_WRITECOPY;
        }
        position=next<end?next:end;
    }
    return 1;
}
static int accessible(const void *pointer,size_t length,int writable) {
    return accessible_range(pointer,length,writable,NULL);
}
static uint32_t word(const void *pointer) { uint32_t value; memcpy(&value,pointer,4);return value; }
static int verified_image(HMODULE image) {
    wchar_t path[MAX_PATH];DWORD length=GetModuleFileNameW(image,path,MAX_PATH);
    return length && length<MAX_PATH?av_ladder_owned_image(path):0;
}
typedef struct { DWORD process,thread; int conflict; } WindowThread;
static BOOL CALLBACK window_thread(HWND window,LPARAM parameter) {
    WindowThread *state=(WindowThread *)parameter; DWORD process=0;
    DWORD thread=GetWindowThreadProcessId(window,&process);
    if(process==state->process && IsWindowVisible(window) && !GetWindow(window,GW_OWNER)) {
        if(state->thread && state->thread!=thread) state->conflict=1;
        state->thread=thread;
    }
    return TRUE;
}
static int same_thread(const AvNativeDelivery *c) { return c && c->thread==GetCurrentThreadId(); }
static int context_present(AvNativeDelivery *c) {
    const uint8_t *ranking=(const uint8_t *)c->ranking;
    const uint8_t *platform;
    if(!accessible((void *)(c->image+0xccf830),4,0)) return context_refused(1);
    platform=(const uint8_t *)(uintptr_t)word((void *)(c->image+0xccf830));
    if(!accessible(platform,0x4c,0)) return context_refused(2);
    if(word(platform)!=c->image+0xb79474) return context_refused(3);
    if(word(platform+0x48)!=(uint32_t)(uintptr_t)c->ranking) return context_refused(4);
    if(!accessible(ranking,0x9c,0)) return context_refused(5);
    if(word(ranking)!=(uint32_t)(uintptr_t)c->table) return context_refused(6);
    if(word(ranking+12)!=(uint32_t)(uintptr_t)c->manager) return context_refused(7);
    return 1;
}
void *av_ladder_delivery_ranking(AvNativeDelivery *c) {
    return same_thread(c) && context_present(c)?c->ranking:NULL;
}
static int executable(uintptr_t address) {
    MEMORY_BASIC_INFORMATION info;DWORD protection;
    if(address<0x10000 || !VirtualQuery((const void *)address,&info,sizeof(info)) ||
       info.State!=MEM_COMMIT || (info.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return 0;
    protection=info.Protect&0xff;
    return protection==PAGE_EXECUTE || protection==PAGE_EXECUTE_READ ||
        protection==PAGE_EXECUTE_READWRITE || protection==PAGE_EXECUTE_WRITECOPY;
}
int av_ladder_delivery_identity_matches(AvNativeDelivery *c) {
    typedef void *(__cdecl *Context)(void *);
    typedef uint8_t (__attribute__((thiscall)) *LoggedOn)(void *);
    typedef uint64_t *(__attribute__((thiscall)) *Identity)(void *,uint64_t *);
    uint8_t *context,*user;uint32_t table,lookup,logged_on,identity;uint64_t id=0;uint64_t *returned;
    if(!same_thread(c) || !context_present(c) ||
       !accessible((void *)(c->image+0xaa15c8),4,0) ||
       !accessible((void *)(c->image+0xcc10d8),4,0)) return 0;
    lookup=word((void *)(c->image+0xaa15c8));if(!executable(lookup)) return 0;
    context=((Context)(uintptr_t)lookup)((void *)(c->image+0xcc10d8));
    if(!accessible(context,8,0)) return 0;
    user=(uint8_t *)(uintptr_t)word(context+4);if(!accessible(user,4,0)) return 0;
    table=word(user);if(!accessible((void *)(uintptr_t)table,12,0)) return 0;
    logged_on=word((void *)(uintptr_t)(table+4));identity=word((void *)(uintptr_t)(table+8));
    if(!executable(logged_on) || !executable(identity) || !((LoggedOn)(uintptr_t)logged_on)(user)) return 0;
    returned=((Identity)(uintptr_t)identity)(user,&id);
    return returned==&id && id==c->own_id;
}
static void *find_ticket(AvNativeDelivery *c,uint32_t id) {
    const uint8_t *manager=(const uint8_t *)c->manager; uint32_t begin,end,capacity,index;
    /* Reuse only a VirtualQuery protection region within this one synchronous
     * traversal. No game callbacks run here; no pointer or lifetime result is
     * cached across traversals, frames, cancellation or native delivery. */
    AccessRange ticket_region={0};
    if(!context_present(c) || !accessible(manager,0x1c,0)) return NULL;
    begin=word(manager+16);end=word(manager+20);capacity=word(manager+24);
    if(begin> end || end>capacity || (end-begin)%4 || (capacity-begin)%4 ||
       (capacity-begin)/4>MAX_TICKETS || (end>begin && !accessible((void *)(uintptr_t)begin,end-begin,0))) return NULL;
    for(index=begin;index<end;index+=4) {
        uint8_t *ticket=(uint8_t *)(uintptr_t)word((void *)(uintptr_t)index);
        uint32_t type;
        if(!accessible_range(ticket,0x24,1,&ticket_region)) continue;
        type=word(ticket);
        /* Original page factory B350B0 uses 8E82F0 (24 bytes); selected
         * factory B35140 uses 777920 (30 bytes), with the same result vector
         * plus its owned selection vector. Accept only these exact types. */
        if(type==c->image+0xb7fcf4) {if(word(ticket+0x14)!=0) continue;}
        else if(type==c->image+0xb6820c) {
            if(word(ticket+0x14)!=1 || !accessible_range(ticket,0x30,1,&ticket_region)) continue;
        } else continue;
        if(word(ticket+0x10)!=1) continue;
        if(word(ticket+4)==id && !ticket[12]) {
            uint32_t first=word(ticket+24),last=word(ticket+28),cap=word(ticket+32);
            /* Fresh native tickets are empty. Refuse to append to a partial
             * or externally modified vector; original completion appends. */
            if(first!=last || last>cap || (cap-first)%4 || (cap-first)/4>10000 ||
               (cap>first && !accessible((void *)(uintptr_t)first,cap-first,1))) return NULL;
            return ticket;
        }
    }
    return NULL;
}
int av_ladder_delivery_claim_frame(AvNativeDelivery *c,uintptr_t caller) {
    static const uint8_t site[]={0xff,0x50,0x1c,0x8b,0x4f,0x50};
    DWORD prior;unsigned i;
    if(!c || c->frame_claimed || c->next_lease!=1 ||
       caller!=c->image+0x4819e7 || !context_present(c) ||
       !accessible((void *)(caller-3),sizeof(site),0) ||
       memcmp((void *)(caller-3),site,sizeof(site))) return 0;
    for(i=0;i<LEASES;i++) if(c->leases[i].lease) return 0;
    prior=c->thread;c->thread=GetCurrentThreadId();
    if(!av_ladder_delivery_identity_matches(c)){c->thread=prior;return 0;}
    c->frame_claimed=1;return 1;
}
AvNativeDelivery *av_ladder_delivery_open(uint64_t own_id) {
    HMODULE image=GetModuleHandleW(NULL); uintptr_t base=(uintptr_t)image;
    WindowThread state; AvNativeDelivery *c; uint8_t *platform,*ranking;int variant;
    OPEN_STAGE(1);
    if(own_id<UINT64_C(10000000000000000) || own_id>=UINT64_C(100000000000000000)) return NULL;
    memset(&state,0,sizeof(state));state.process=GetCurrentProcessId();
    OPEN_STAGE(2);
    if(!EnumWindows(window_thread,(LPARAM)&state) || state.conflict || !state.thread ||
       state.thread!=GetCurrentThreadId()) return NULL;
    OPEN_STAGE(3);
    if(!(variant=verified_image(image))) return NULL;
    OPEN_STAGE(4);
    if(!accessible((void *)(base+0x735290),10,0) ||
       !av_ladder_completion_prefix((const uint8_t *)(base+0x735290),10,(uint32_t)base) ||
       !accessible((void *)(base+0xccf830),4,0)) return NULL;
    OPEN_STAGE(5);
    platform=(uint8_t *)(uintptr_t)word((void *)(base+0xccf830));
    if(!accessible(platform,0x4c,0) || word(platform)!=base+0xb79474) return NULL;
    OPEN_STAGE(6);
    ranking=(uint8_t *)(uintptr_t)word(platform+0x48);
    if(!accessible(ranking,0x9c,0) || word(ranking)!=base+0xb79660) return NULL;
    OPEN_STAGE(7);
    if(word(ranking+0x38)!=0) return NULL;
    OPEN_STAGE(8);
    if(word(ranking+0x94)!=word(ranking+0x98)) return NULL;
    OPEN_STAGE(9);
    c=(AvNativeDelivery *)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*c));
    if(!c) return NULL;
    c->thread=state.thread;c->image=base;c->own_id=own_id;c->next_lease=1;c->static_isolation=variant==2;
    c->ranking=ranking;c->manager=(void *)(uintptr_t)word(ranking+12);
    c->table=(const uint32_t *)(base+0xb79660);
    OPEN_STAGE(10);
    if(!context_present(c)) {HeapFree(GetProcessHeap(),0,c);return NULL;}
    OPEN_STAGE(100);
    return c;
}
int av_ladder_delivery_static_isolation(AvNativeDelivery *c) {
    return same_thread(c) && context_present(c)?c->static_isolation:-1;
}
int av_ladder_delivery_expect_table(AvNativeDelivery *c,const uint32_t table[16]) {
    unsigned i;const uint32_t *original;
    if(!same_thread(c) || !context_present(c) || !accessible(table,64,0)) return 0;
    original=(const uint32_t *)(c->image+0xb79660);
    for(i=0;i<16;i++) {
        if(i!=1 && i!=3 && i!=5 && i!=7 && i!=11 && i!=13 && i!=14 && i!=15) {
            if(table[i]!=original[i]) return 0;
        } else {
            MEMORY_BASIC_INFORMATION info;DWORD protection;
            if(!VirtualQuery((const void *)(uintptr_t)table[i],&info,sizeof(info)) ||
               info.State!=MEM_COMMIT || (info.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return 0;
            protection=info.Protect&0xff;
            if(protection!=PAGE_EXECUTE && protection!=PAGE_EXECUTE_READ &&
               protection!=PAGE_EXECUTE_READWRITE && protection!=PAGE_EXECUTE_WRITECOPY) return 0;
        }
    }
    c->table=table;return 1;
}
int av_ladder_delivery_restore_replaced_manager(AvNativeDelivery *c) {
    uint8_t *platform,*ranking;uint32_t original,expected;
    if(!same_thread(c)) return -1;
    original=(uint32_t)(c->image+0xb79660);expected=(uint32_t)(uintptr_t)c->table;
    if(expected==original || !accessible((void *)(c->image+0xccf830),4,0)) return 0;
    platform=(uint8_t *)(uintptr_t)word((void *)(c->image+0xccf830));
    ranking=(uint8_t *)c->ranking;
    if(!accessible(platform,0x4c,0) || word(platform)!=c->image+0xb79474 ||
       word(platform+0x48)!=(uint32_t)(uintptr_t)ranking ||
       !accessible(ranking,0x9c,0) || word(ranking)!=expected ||
       word(ranking+12)==(uint32_t)(uintptr_t)c->manager) return 0;
    if(!accessible(ranking,4,1) ||
       (uint32_t)InterlockedCompareExchange((volatile LONG *)ranking,(LONG)original,(LONG)expected)!=expected) return -1;
    c->table=(const uint32_t *)(uintptr_t)original;
    return 1;
}
uint64_t av_ladder_delivery_capture(AvNativeDelivery *c,uint32_t id,const AvLadderRequest *q) {
    unsigned i; void *ticket;
    if(!same_thread(c) || !av_ladder_request_valid(q) || !c->next_lease ||
       !(ticket=find_ticket(c,id))) return 0;
    if(word((uint8_t *)ticket+0x14)!=(uint32_t)(q->kind==AV_LADDER_SELECTED)) return 0;
    for(i=0;i<LEASES;i++) if(c->leases[i].lease && c->leases[i].ticket_id==id) return 0;
    for(i=0;i<LEASES;i++) if(!c->leases[i].lease) {
        Lease *l=&c->leases[i];l->lease=c->next_lease++;l->ticket_id=id;l->ticket=ticket;l->request=*q;
        return l->lease;
    }
    return 0;
}
static Lease *find_lease(AvNativeDelivery *c,uint64_t id) {
    unsigned i;if(!id) return NULL;
    for(i=0;i<LEASES;i++) if(c->leases[i].lease==id) return &c->leases[i];
    return NULL;
}
static void release(Lease *l) {
    if(l->selection) {
        SecureZeroMemory(l->selection,l->selection_bytes);
        HeapFree(GetProcessHeap(),0,l->selection);
    }
    SecureZeroMemory(l,sizeof(*l));
}
uint64_t av_ladder_delivery_capture_selection(AvNativeDelivery *c,uint32_t id,uint32_t season,
    const uint64_t *ids,uint32_t count) {
    AvLadderRequest q;AvLadderSelection *selection;Lease *l;unsigned i,groups=0;
    size_t bytes=av_ladder_selection_bytes(count);uint64_t lease;
    if(!same_thread(c) || count<=100 || !bytes || !accessible(ids,count*sizeof(*ids),0)) return 0;
    for(i=0;i<LEASES;i++) if(c->leases[i].selection) groups++;
    if(groups>=2) return 0;
    memset(&q,0,sizeof(q));q.from=1;q.limit=1;q.kind=AV_LADDER_SELECTED;q.season=season;
    lease=av_ladder_delivery_capture(c,id,&q);if(!lease) return 0;
    l=find_lease(c,lease);
    selection=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
    if(!selection || !av_ladder_selection_init(selection,bytes,(uint32_t)(uintptr_t)selection,c->own_id,season,ids,count)) {
        if(selection) {SecureZeroMemory(selection,bytes);HeapFree(GetProcessHeap(),0,selection);}
        release(l);return 0;
    }
    l->selection=selection;l->selection_bytes=bytes;return lease;
}
int av_ladder_delivery_selection_next(AvNativeDelivery *c,uint64_t id,AvLadderRequest *q) {
    Lease *l;
    if(!same_thread(c)) return 0;
    l=find_lease(c,id);
    return l && l->selection && find_ticket(c,l->ticket_id)==l->ticket && av_ladder_selection_next(l->selection,q);
}
int av_ladder_delivery_selection_restart(AvNativeDelivery *c,uint64_t id) {
    Lease *l;
    if(!same_thread(c)) return 0;
    l=find_lease(c,id);
    return l && l->selection && find_ticket(c,l->ticket_id)==l->ticket && av_ladder_selection_restart(l->selection);
}
int av_ladder_delivery_selection_append(AvNativeDelivery *c,uint64_t id,const uint8_t *packet,size_t length) {
    typedef void (__attribute__((thiscall)) *Complete)(void *,uint32_t,const AvNativeVector32 *);
    Lease *l;int result;const AvNativeVector32 *vector;
    if(!same_thread(c)) return -1;
    l=find_lease(c,id);if(!l || !l->selection) return -1;
    if(find_ticket(c,l->ticket_id)!=l->ticket) {release(l);return -1;}
    result=av_ladder_selection_append(l->selection,packet,length);
    if(!result || result==-3) return result;
    vector=av_ladder_selection_vector(l->selection);
    if(result!=1 || !vector) {release(l);return -2;}
    ((Complete)(c->image+0x735290))(c->manager,l->ticket_id,vector);
    release(l);return 1;
}
int av_ladder_delivery_pending(AvNativeDelivery *c,uint64_t id) {
    Lease *l;if(!same_thread(c)) return -1;
    l=find_lease(c,id);if(!l) return 0;
    return find_ticket(c,l->ticket_id)==l->ticket;
}
int av_ladder_delivery_complete(AvNativeDelivery *c,uint64_t id,const uint8_t *packet,size_t length) {
    typedef void (__attribute__((thiscall)) *Complete)(void *,uint32_t,AvNativeVector32 *);
    Lease *stored,lease;
    if(!same_thread(c)) return -1;
    stored=find_lease(c,id);if(!stored) return 0;
    if(stored->selection) {release(stored);return -2;} /* Never bypass the full-selection path. */
    lease=*stored;SecureZeroMemory(stored,sizeof(*stored));
    if(find_ticket(c,lease.ticket_id)!=lease.ticket) return 0;
    if(!av_ladder_reply_matches(packet,length,c->own_id,&lease.request) ||
       !av_ladder_native_view(packet,length,(uint32_t)(uintptr_t)&c->view,&c->view)) return -2;
    ((Complete)(c->image+0x735290))(c->manager,lease.ticket_id,&c->view.vector);
    SecureZeroMemory(&c->view,sizeof(c->view));return 1;
}
int av_ladder_delivery_cancel(AvNativeDelivery *c,uint64_t id) {
    Lease *l;if(!same_thread(c)) return -1;
    l=find_lease(c,id);if(!l) return 0;
    release(l);return 1;
}
int av_ladder_delivery_close(AvNativeDelivery *c) {
    unsigned i;
    if(!same_thread(c)) return 0;
    for(i=0;i<LEASES;i++) if(c->leases[i].lease) release(&c->leases[i]);
    SecureZeroMemory(c,sizeof(*c));HeapFree(GetProcessHeap(),0,c);return 1;
}
