#include "ladder_leagues.h"
#include <windows.h>
#include <psapi.h>
#include <string.h>
#include <limits.h>

#define LEAGUE_REFRESH_MS 60000u
#define MAX_NATIVE_TICKETS 10000u
#define RESIDENT_PAGES 16u
typedef struct { uintptr_t begin,end; } WritableRange;
static int accessible(DWORD protection,int write) {
    DWORD p=protection&0xff;
    if(protection&(PAGE_GUARD|PAGE_NOACCESS)) return 0;
    if(p!=PAGE_READONLY && p!=PAGE_READWRITE && p!=PAGE_WRITECOPY &&
       p!=PAGE_EXECUTE_READ && p!=PAGE_EXECUTE_READWRITE && p!=PAGE_EXECUTE_WRITECOPY) return 0;
    return !write || p==PAGE_READWRITE || p==PAGE_WRITECOPY ||
        p==PAGE_EXECUTE_READWRITE || p==PAGE_EXECUTE_WRITECOPY;
}
/* VirtualQuery also measures the whole run of pages that share attributes.
 * In the game's 30-50 MB heap regions one call takes 0.1-0.5 ms: 0.6 ms per
 * frame for the idle probe and 40 ms per ticket scan on a fast PC. The working
 * set query answers for the requested pages only. Pages it does not report
 * resident and accessible are decided by VirtualQuery, which keeps the
 * accepted memory identical; a guard page is never touched by either. */
static int resident(uintptr_t start,uintptr_t end,int write) {
    PSAPI_WORKING_SET_EX_INFORMATION pages[RESIDENT_PAGES];
    uintptr_t first=start>>12,count=((end-1)>>12)-first+1;unsigned i;
    if(count>RESIDENT_PAGES) return 0;
    for(i=0;i<count;i++) pages[i].VirtualAddress=(void *)((first+i)<<12);
    if(!K32QueryWorkingSetEx(GetCurrentProcess(),pages,(DWORD)(count*sizeof(pages[0])))) return 0;
    for(i=0;i<count;i++)
        if(!pages[i].VirtualAttributes.Valid || !accessible(pages[i].VirtualAttributes.Win32Protection,write)) return 0;
    return 1;
}
static int memory_range(uintptr_t start,size_t length,int write,WritableRange *cache) {
    uintptr_t end=start+length;
    if(start<0x10000 || end<start || end>UINT32_MAX) return 0;
    if(start<end && resident(start,end,write)) return 1;
    while(start<end) {
        MEMORY_BASIC_INFORMATION r;uintptr_t next;
        if(cache && start>=cache->begin && start<cache->end) {
            start=cache->end<end?cache->end:end;continue;
        }
        if(!VirtualQuery((void *)start,&r,sizeof(r)) || r.State!=MEM_COMMIT || !accessible(r.Protect,write)) return 0;
        next=(uintptr_t)r.BaseAddress+r.RegionSize;if(next<=start) return 0;
        if(cache && write) {cache->begin=(uintptr_t)r.BaseAddress;cache->end=next;}
        start=next<end?next:end;
    }
    return 1;
}
static int memory(uintptr_t start,size_t length,int write) {
    return memory_range(start,length,write,NULL);
}
static uint32_t word(uintptr_t p) {uint32_t v;memcpy(&v,(void *)p,4);return v;}
static void set_word(uintptr_t p,uint32_t v) {memcpy((void *)p,&v,4);}
static int vector(uintptr_t p,uint32_t width,uint32_t maximum,uint32_t *begin,uint32_t *end) {
    uint32_t b=word(p),e=word(p+4),c=word(p+8);
    if(b>e || e>c || (!b && c) || (e-b)%width || (c-b)%width ||
       (c-b)/width>maximum || (c>b && !memory(b,c-b,1))) return 0;
    *begin=b;*end=e;return 1;
}
static int refresh(AvLadderLeagues *state,uintptr_t image,void *ranking,
    const AvLadderSeasonMetadata *metadata,uint32_t now,int apply) {
    typedef void (__attribute__((thiscall)) *Init)(void *);
    typedef void (__attribute__((thiscall)) *Remove)(void *,uint32_t);
    uintptr_t platform,model,manager;uint32_t begin,end,tbegin,tend,count,ids[9];
    unsigned i,j,retire=0,ready=0;int changed,first;
    /* Only synchronous validation shares this protection range. All handles
     * validate before Remove/Init callbacks; no range survives this call. */
    WritableRange ticket_region={0};
    if(!state || !metadata || !metadata->valid || !metadata->season ||
       metadata->season>INT32_MAX || metadata->population>INT32_MAX ||
       image<0x10000 || image>UINT32_MAX-0xccf834 || !memory(image+0xccf830,4,0)) return 0;
    platform=word(image+0xccf830);
    if(!memory(platform,0x64,0) || word(platform)!=image+0xb79474 ||
       word(platform+0x48)!=(uint32_t)(uintptr_t)ranking || !memory((uintptr_t)ranking,0x24,0) ||
       word((uintptr_t)ranking+0x20)!=metadata->season) return 0;
    model=word(platform+0x60);
    if(!memory(model,0x2c,1) || word(model)!=(uint32_t)(uintptr_t)ranking || word(model+8)!=1 ||
       !vector(model+0x14,28,32,&begin,&end)) return 0;
    count=(end-begin)/28;
    if(count!=0 && count!=9) return 0;
    first=state->model!=model;
    changed=first || state->season!=metadata->season || state->population!=metadata->population;
    for(i=0;i<count;i++) if(*(uint8_t *)(uintptr_t)(begin+i*28+0x10)==1) ready++;
    /* Periodic refresh only after the previous native requests have finished.
     * A real population/season change invalidates even pending old thresholds. */
    if(!changed && !(metadata->population && count==9 && ready==9 && now-state->refreshed_at>=LEAGUE_REFRESH_MS)) return 1;
    if(!apply) return 2; // Read-only probe: all mutation stays behind identity validation.
    if(first && !metadata->population && !count) {
        *state=(AvLadderLeagues){model,metadata->season,0,now};return 1;
    }
    manager=word((uintptr_t)ranking+0xc);
    /* Actual owned manager 00857500/00857560: removal callback is RET 4,
     * without Steam operations. Reject another manager before any mutation. */
    if(!memory(manager,0x1c,1) || word(manager)!=image+0xb766bc ||
       !vector(manager+0x10,4,MAX_NATIVE_TICKETS,&tbegin,&tend)) return 0;
    for(i=0;i<count;i++) {
        uint32_t id=word(begin+i*28+8),result_begin,result_end;uintptr_t found=0;
        if(id==UINT32_MAX) continue;
        for(j=0;j<retire;j++) if(ids[j]==id) break;
        if(j<retire) continue;
        for(j=tbegin;j<tend;j+=4) {
            uintptr_t ticket=word(j);
            if(!memory_range(ticket,0x24,1,&ticket_region)) return 0;
            if(word(ticket+4)==id) {found=ticket;break;}
        }
        if(!found || word(found)!=image+0xb7fcf4 || word(found+0x10)!=1 || word(found+0x14)!=0 ||
           word(found+8)>INT32_MAX || (!first && word(found+8)!=state->season) ||
           !vector(found+0x18,4,10000,&result_begin,&result_end)) return 0;
        ids[retire++]=id;
    }
    /* The original manager owns tickets/results. Retire exact model handles
     * through its deleting destructor and vector erase, never free them here.
     * Delivery leases subsequently reject missing IDs before dereferencing. */
    for(i=0;i<retire;i++) ((Remove)(image+0x733b40))(ranking,ids[i]);
    set_word(model+0x18,begin);*(uint8_t *)(uintptr_t)(model+0x24)=0;
    /* Boundaries are POD; reuse their native allocation/capacity. The original
     * initializer appends nine fresh records for positive population, or none
     * for an empty season. Its readiness calls still use guarded private data. */
    ((Init)(image+0x39a310))((void *)model);
    *state=(AvLadderLeagues){model,metadata->season,metadata->population,now};return 2;
}

int av_ladder_leagues_needs_refresh(AvLadderLeagues *state,uintptr_t image,void *ranking,
    const AvLadderSeasonMetadata *metadata,uint32_t now) {
    /* An unrecognized model is never treated as a verified idle state. */
    return refresh(state,image,ranking,metadata,now,0)!=1;
}
int av_ladder_leagues_refresh(AvLadderLeagues *state,uintptr_t image,void *ranking,
    const AvLadderSeasonMetadata *metadata,uint32_t now) {
    return refresh(state,image,ranking,metadata,now,1);
}
