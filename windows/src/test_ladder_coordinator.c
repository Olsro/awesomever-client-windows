#include "ladder_coordinator.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(value,message) do {if(!(value)) {fprintf(stderr,"FAIL: %s (line %d)\n",message,__LINE__);exit(1);}} while(0)
typedef struct {uint32_t id;AvLadderRequest request;int ready,error;size_t length;uint8_t packet[AV_LADDER_MAX_PACKET];} NetworkJob;
typedef struct {uint64_t id;uint32_t ticket;AvLadderRequest request;int pending;AvLadderSelection *selection;} NativeLease;
static NetworkJob network[64];static NativeLease leases[64];
static AvLadderCoordinator c;static uint32_t next_worker=1,submissions,cancellations;
static uint64_t next_lease=1,own;static unsigned captures,abandoned,completed;
static int fail_submit;static uint8_t empty[56];static unsigned scenarios;
static void put32(uint8_t *b,unsigned offset,uint32_t n) {unsigned i;for(i=0;i<4;i++) b[offset+i]=(uint8_t)(n>>(8*i));}
static void put64(uint8_t *b,unsigned offset,uint64_t n) {unsigned i;for(i=0;i<8;i++) b[offset+i]=(uint8_t)(n>>(8*i));}
static NetworkJob *net(uint32_t id) {unsigned i;for(i=0;i<64;i++) if(network[i].id==id) return &network[i];return NULL;}
static NativeLease *lease(uint64_t id) {unsigned i;for(i=0;i<64;i++) if(leases[i].id==id) return &leases[i];return NULL;}
static uint32_t submit(void *ignored,const AvLadderRequest *q) {
    unsigned i;(void)ignored;CHECK(av_ladder_request_valid(q),"coordinator emitted invalid request");
    if(fail_submit) return 0;
    for(i=0;i<64;i++) if(!network[i].id) {network[i].id=next_worker++;network[i].request=*q;submissions++;return network[i].id;}
    return 0;
}
static int poll(void *ignored,uint32_t id,uint8_t *packet,size_t *length,int *error) {
    NetworkJob *j=net(id);(void)ignored;*length=0;*error=AV_LADDER_UNAVAILABLE;
    memset(packet,0,AV_LADDER_MAX_PACKET);if(!j) return -1;if(!j->ready) return 0;
    *length=j->length;*error=j->error;memcpy(packet,j->packet,j->length);
    memset(j,0,sizeof(*j));return 1;
}
static void cancel(void *ignored,uint32_t id) {NetworkJob *j=net(id);(void)ignored;if(j) {memset(j,0,sizeof(*j));cancellations++;}}
static uint64_t capture(void *ignored,uint32_t ticket,const AvLadderRequest *q) {
    unsigned i;(void)ignored;for(i=0;i<64;i++) if(!leases[i].id) {
        leases[i]=(NativeLease){.id=next_lease++,.ticket=ticket,.request=*q,.pending=1};captures++;return leases[i].id;
    }return 0;
}
static int pending(void *ignored,uint64_t id) {NativeLease *l=lease(id);(void)ignored;return l&&l->pending;}
static int complete(void *ignored,uint64_t id,const uint8_t *packet,size_t length) {
    NativeLease *l=lease(id);(void)ignored;CHECK(l&&l->pending,"delivery to stale native ticket");
    if(!av_ladder_reply_matches(packet,length,own,&l->request)) return -2;
    l->pending=0;completed++;return 1;
}
static void abandon(void *ignored,uint64_t id) {NativeLease *l=lease(id);(void)ignored;if(l) {free(l->selection);memset(l,0,sizeof(*l));abandoned++;}}
static uint64_t capture_selection(void *ignored,uint32_t ticket,uint32_t season,const uint64_t *ids,uint32_t count) {
    AvLadderRequest q;uint64_t id;NativeLease *l;size_t bytes=av_ladder_selection_bytes(count);
    memset(&q,0,sizeof(q));q.season=season;q.from=1;q.limit=1;q.kind=AV_LADDER_SELECTED;
    id=capture(ignored,ticket,&q);l=lease(id);CHECK(l && bytes,"selection capture");
    l->selection=malloc(bytes);CHECK(l->selection,"selection allocation");
    CHECK(av_ladder_selection_init(l->selection,bytes,0x03000000,own,season,ids,count),"selection initialization");return id;
}
static int selection_next(void *ignored,uint64_t id,AvLadderRequest *q) {
    NativeLease *l=lease(id);(void)ignored;return l&&l->pending&&av_ladder_selection_next(l->selection,q);
}
static int selection_append(void *ignored,uint64_t id,const uint8_t *packet,size_t length) {
    NativeLease *l=lease(id);int result;(void)ignored;CHECK(l&&l->pending,"selection delivered to stale ticket");
    result=av_ladder_selection_append(l->selection,packet,length);
    if(result==1) {l->pending=0;completed++;}return result;
}
static int selection_restart(void *ignored,uint64_t id) {
    NativeLease *l=lease(id);(void)ignored;return l&&l->pending&&av_ladder_selection_restart(l->selection);
}
static void reply(uint32_t id,uint32_t season,uint32_t flags,uint64_t time) {
    NetworkJob *j=net(id);CHECK(j,"no pending worker request");
    memcpy(j->packet,empty,56);put32(j->packet,8,season);put32(j->packet,20,j->request.from);
    put32(j->packet,44,flags);put64(j->packet,48,time);j->ready=1;j->error=AV_LADDER_OK;j->length=56;
}
static void reset(void) {
    AvLadderCoordinatorOps ops={NULL,NULL,submit,poll,cancel,capture,pending,complete,abandon,
        capture_selection,selection_next,selection_append,selection_restart};
    for(unsigned i=0;i<64;i++) free(leases[i].selection);
    memset(network,0,sizeof(network));memset(leases,0,sizeof(leases));fail_submit=0;
    next_worker=1;next_lease=1;submissions=cancellations=captures=abandoned=completed=0;
    CHECK(av_ladder_coordinator_init(&c,own,&ops),"initialization failed");
}
static void seed(uint32_t now) {
    AvLadderSeasonMetadata metadata;
    CHECK(!av_ladder_coordinator_metadata(&c,0,now,&metadata),"unfetched season marked ready");
    CHECK(metadata.valid==0 && c.metadata_id,"missing metadata did not queue");
    reply(c.metadata_id,1,0,1000);CHECK(av_ladder_coordinator_pump(&c,now+1)==0,"metadata completed native ticket");
    CHECK(av_ladder_coordinator_metadata(&c,0,now+2,&metadata) && metadata.season==1 && !metadata.population,"empty season not ready");
}
static AvLadderRequest page(void) {AvLadderRequest q;memset(&q,0,sizeof(q));q.from=1;q.limit=20;return q;}
static void no_work(void) {unsigned i;for(i=0;i<64;i++) CHECK(!network[i].id&&!leases[i].id,"leaked job/lease");}
static void fixture_reply(const char *root,uint32_t id,unsigned batch) {
    char path[4096];FILE *f;NetworkJob *j=net(id);CHECK(j,"missing selection job");
    CHECK(snprintf(path,sizeof(path),"%s/selected-batch-%u.bin",root,batch)<(int)sizeof(path),"selection fixture path");
    f=fopen(path,"rb");CHECK(f,"missing selection fixture");j->length=fread(j->packet,1,sizeof(j->packet),f);
    CHECK(!ferror(f)&&fgetc(f)==EOF,"selection fixture extent");fclose(f);
    j->ready=1;j->error=AV_LADDER_OK;
}
int main(int argc,char **argv) {
    FILE *f;char path[4096];AvLadderSnapshot snapshot;AvLadderRequest q;AvLadderSeasonMetadata metadata;
    unsigned i;uint32_t worker;uint64_t token;
    CHECK(argc==2,"supply Java-produced synthetic fixtures");
    CHECK(snprintf(path,sizeof(path),"%s/zero.bin",argv[1])<(int)sizeof(path),"fixture path");
    f=fopen(path,"rb");CHECK(f,"missing zero fixture");CHECK(fread(empty,1,56,f)==56 && fgetc(f)==EOF,"nonempty fixture");fclose(f);
    CHECK(av_ladder_decode(empty,56,&snapshot),"invalid Java fixture");own=snapshot.own_platform_id;
    reset();CHECK(av_ladder_coordinator_frame_work(&c,100,&metadata),"initial work missing");
    CHECK(!submissions&&!captures,"work probe has side effects");
    seed(100);CHECK(submissions==1 && !captures,"metadata manufactured native rows");scenarios++;
    CHECK(!av_ladder_coordinator_frame_work(&c,10100,&metadata)&&metadata.valid,"fresh idle frame has work");
    CHECK(av_ladder_coordinator_frame_work(&c,10101,&metadata)&&metadata.valid,"exact refresh boundary missed");
    CHECK(submissions==1&&!captures,"work probe submits or captures");
    c.retry_pending=1;c.retry_at=10101;
    CHECK(!av_ladder_coordinator_frame_work(&c,11100,&metadata),"retry delay ignored");
    CHECK(av_ladder_coordinator_frame_work(&c,11101,&metadata),"retry boundary missed");c.retry_pending=0;
    c.seasons[0].flags=1;CHECK(!av_ladder_coordinator_frame_work(&c,50000,&metadata),"immutable season polled");c.seasons[0].flags=0;
    c.seasons[0].received_at=UINT32_MAX-500;
    CHECK(!av_ladder_coordinator_frame_work(&c,9498,&metadata),"wraparound refresh early");
    CHECK(av_ladder_coordinator_frame_work(&c,9499,&metadata),"wraparound refresh lost");c.seasons[0].received_at=101;
    c.metadata_id=99;CHECK(av_ladder_coordinator_frame_work(&c,200,&metadata),"inflight metadata skipped");c.metadata_id=0;
    c.jobs[0].lease=99;CHECK(av_ladder_coordinator_frame_work(&c,200,&metadata),"inflight native lease skipped");c.jobs[0].lease=0;
    scenarios++;

    {
        AvLadderCoordinator before=c;
        for(i=0;i<1000;i++) CHECK(av_ladder_coordinator_metadata_read(&c,0,200,&metadata),"public snapshot unreadable");
        CHECK(metadata.valid && metadata.season==1 && metadata.population==0,"empty public season fabricated");
        CHECK(!memcmp(&c,&before,sizeof(c)) && submissions==1 && !captures,"public read has side effects");
        CHECK(!av_ladder_coordinator_metadata_read(&c,0,10101,&metadata) && !metadata.valid,"refresh boundary bypassed");
        c.metadata_id=99;
        CHECK(av_ladder_coordinator_metadata_read(&c,0,10101,&metadata),"inflight refresh hides fresh public data");
        CHECK(!av_ladder_coordinator_metadata_read(&c,0,30101,&metadata) && !metadata.valid,"inflight refresh extends expiry");
        c.metadata_id=0;c.retry_pending=1;c.retry_at=10101;
        CHECK(av_ladder_coordinator_metadata_read(&c,0,11100,&metadata),"retry cooldown loses fresh data");
        CHECK(!av_ladder_coordinator_metadata_read(&c,0,11101,&metadata),"retry boundary bypassed");
        c=before;c.seasons[0].flags=1;
        CHECK(av_ladder_coordinator_metadata_read(&c,1,50000,&metadata),"immutable public metadata expires");
        CHECK(!av_ladder_coordinator_metadata_read(&c,2,50000,&metadata) && !metadata.valid,"unknown season substituted");
        c=before;c.seasons[0].received_at=UINT32_MAX-500;
        CHECK(av_ladder_coordinator_metadata_read(&c,0,9498,&metadata),"wraparound expires early");
        CHECK(!av_ladder_coordinator_metadata_read(&c,0,9499,&metadata),"wraparound misses refresh");
        c.active=0;CHECK(!av_ladder_coordinator_metadata_read(&c,0,0,&metadata) && !metadata.valid,"detached snapshot exposed");
        CHECK(!av_ladder_coordinator_metadata_read(NULL,0,0,&metadata) && !metadata.valid,"null coordinator output");
        CHECK(!av_ladder_coordinator_metadata_read(&before,0,200,NULL),"null output accepted");
        CHECK(!av_ladder_coordinator_metadata_read(&before,UINT32_MAX,200,&metadata),"invalid season accepted");
        c=before;CHECK(submissions==1 && !captures,"public reads queued requests");scenarios+=6;
    }

    for(i=0;i<1000;i++) CHECK(av_ladder_coordinator_metadata(&c,0,200,&metadata),"cached readiness");
    CHECK(submissions==1,"per-frame metadata flooded server");scenarios++;
    q=page();CHECK(av_ladder_coordinator_request(&c,7,&q,201),"valid ticket rejected");
    worker=c.jobs[0].worker_id;token=c.jobs[0].lease;
    CHECK(net(worker)->request.season==1 && lease(token)->request.season==1,"current not pinned before capture");
    CHECK(!av_ladder_coordinator_request(&c,7,&q,201) && captures==1,"duplicate ticket captured");scenarios++;
    CHECK(av_ladder_coordinator_metadata(&c,0,10101,&metadata) && c.metadata_id,"refresh not queued");
    reply(c.metadata_id,2,0,2000);av_ladder_coordinator_pump(&c,10102);
    CHECK(av_ladder_coordinator_metadata(&c,0,10103,&metadata) && metadata.season==2,"rollover not adopted");
    reply(worker,1,1,2001);CHECK(av_ladder_coordinator_pump(&c,10104)==1 && completed==1,"pinned old-season completion lost");
    CHECK(av_ladder_coordinator_pump(&c,10105)==0 && completed==1,"duplicate native delivery");scenarios++;
    reset();seed(100);q=page();CHECK(av_ladder_coordinator_request(&c,8,&q,104),"request");
    worker=c.jobs[0].worker_id;lease(c.jobs[0].lease)->pending=0;reply(worker,1,0,2000);
    CHECK(!av_ladder_coordinator_pump(&c,105) && !completed && cancellations==1,"closed screen result delivered");no_work();scenarios++;
    reset();seed(100);q=page();CHECK(av_ladder_coordinator_request(&c,9,&q,104),"request");
    worker=c.jobs[0].worker_id;reply(worker,1,0,2000);put64(net(worker)->packet,24,own+1000000);
    CHECK(!av_ladder_coordinator_pump(&c,105) && !completed && c.last_error==AV_LADDER_BAD_REPLY,"wrong player delivered");no_work();scenarios++;
    reset();CHECK(!av_ladder_coordinator_metadata(&c,0,0,&metadata),"unexpected ready");
    worker=c.metadata_id;reply(worker,1,0,1000);put64(net(worker)->packet,24,own+1);av_ladder_coordinator_pump(&c,1);
    CHECK(!c.current_season && c.last_error==AV_LADDER_BAD_REPLY,"wrong player metadata cached");
    CHECK(!av_ladder_coordinator_metadata(&c,0,500,&metadata) && submissions==1,"retry loop flooded worker");
    CHECK(!av_ladder_coordinator_metadata(&c,0,1001,&metadata) && submissions==2,"retry remained stuck");scenarios++;
    reset();seed(0);CHECK(av_ladder_coordinator_metadata(&c,0,10002,&metadata),"refresh grace missing");
    CHECK(!av_ladder_coordinator_metadata(&c,0,30001,&metadata),"expired live metadata marked ready");
    av_ladder_coordinator_pump(&c,30002);CHECK(!c.metadata_id && c.last_error==AV_LADDER_UNAVAILABLE,"metadata deadline missing");scenarios++;
    reset();seed(UINT32_MAX-10);CHECK(av_ladder_coordinator_metadata(&c,0,5,&metadata) && submissions==1,"tick wrap expired fresh data");scenarios++;
    reset();seed(100);q=page();q.season=1;
    CHECK(av_ladder_coordinator_request(&c,10,&q,104),"request");
    av_ladder_coordinator_pump(&c,12104);CHECK(cancellations==1 && !completed,"native deadline missing");no_work();scenarios++;
    reset();seed(100);q=page();fail_submit=1;CHECK(!av_ladder_coordinator_request(&c,11,&q,104) && abandoned==1,"submit failure leaked native lease");no_work();scenarios++;
    reset();seed(100);q=page();for(i=0;i<AV_COORDINATOR_JOBS;i++) CHECK(av_ladder_coordinator_request(&c,100+i,&q,104),"bounded capacity too small");
    CHECK(!av_ladder_coordinator_request(&c,500,&q,104) && captures==AV_COORDINATOR_JOBS,"native capacity exceeded");
    CHECK(av_ladder_coordinator_metadata(&c,0,10101,&metadata) && c.metadata_id,"metadata slot not reserved");
    av_ladder_coordinator_detach(&c);no_work();CHECK(!av_ladder_coordinator_pump(&c,10102) && !av_ladder_coordinator_request(&c,600,&q,10102),"detached coordinator accepted work");scenarios++;
    reset();seed(100);CHECK(!av_ladder_coordinator_metadata(&c,3,104,&metadata),"unknown archive ready");
    reply(c.metadata_id,3,1,2000);av_ladder_coordinator_pump(&c,105);
    CHECK(av_ladder_coordinator_metadata(&c,3,100000,&metadata) && metadata.season==3 && submissions==2,"immutable archive refetched");
    CHECK(c.current_season==1,"archive replaced current season");scenarios++;
    reset();seed(100);for(i=2;i<=10;i++) {
        CHECK(!av_ladder_coordinator_metadata(&c,i,100+i,&metadata),"unknown season");
        reply(c.metadata_id,i,1,2000+i);av_ladder_coordinator_pump(&c,101+i);
    }
    CHECK(av_ladder_coordinator_metadata(&c,1,200,&metadata),"archive eviction removed current season");scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_metadata(&c,0,10101,&metadata),"refresh ready");
    reply(c.metadata_id,1,0,999);av_ladder_coordinator_pump(&c,10102);
    CHECK(av_ladder_coordinator_metadata(&c,1,10103,&metadata) && metadata.as_of==1000 && metadata.received_at==101,"older response refreshed metadata freshness");scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_metadata(&c,0,10101,&metadata),"refresh ready");
    reply(c.metadata_id,2,0,2000);av_ladder_coordinator_pump(&c,10102);
    CHECK(av_ladder_coordinator_metadata(&c,0,20102,&metadata),"second refresh");
    reply(c.metadata_id,1,0,3000);av_ladder_coordinator_pump(&c,20103);
    CHECK(c.current_season==2 && c.last_error==AV_LADDER_BAD_REPLY,"current season regressed");scenarios++;
    av_ladder_coordinator_detach(&c);no_work();
    reset();seed(100);q=page();q.kind=AV_LADDER_SELECTED;q.limit=1;
    CHECK(av_ladder_coordinator_request(&c,900,&q,104),"zero-friend ticket rejected");
    CHECK(completed==0 && submissions==2,"zero-friend request completed without server response");
    worker=c.jobs[0].worker_id;reply(worker,1,4,2000);put32(net(worker)->packet,20,0);
    CHECK(av_ladder_coordinator_pump(&c,105)==1 && completed==1,"zero-friend authenticated completion failed");
    no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_request(&c,901,&q,104),"zero-friend ticket rejected");
    worker=c.jobs[0].worker_id;reply(worker,1,0,2000);
    CHECK(!av_ladder_coordinator_pump(&c,105) && !completed && c.last_error==AV_LADDER_BAD_REPLY,"page substituted for zero-friend selection");
    no_work();scenarios++;
    av_ladder_coordinator_detach(&c);
    uint64_t ids[400];for(i=0;i<400;i++) ids[i]=own-200+400-i;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,902,0,ids,400,104),"large selection rejected");
    CHECK(!av_ladder_coordinator_selection(&c,902,0,ids,400,104) && captures==1,"duplicate full ticket accepted");
    for(i=0;i<4;i++) {
        worker=c.jobs[0].worker_id;CHECK(net(worker)->request.season==1,"full selection current season not pinned");
        fixture_reply(argv[1],worker,i);
        CHECK(av_ladder_coordinator_pump(&c,105+i)==(i==3?1:0),"full selection pump completion");
        CHECK(completed==(i==3?1u:0u),"partial selection completed native ticket");
    }
    no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,903,0,ids,400,104),"large selection");
    fixture_reply(argv[1],c.jobs[0].worker_id,0);CHECK(!av_ladder_coordinator_pump(&c,105),"partial completion");
    lease(c.jobs[0].lease)->pending=0;
    CHECK(!av_ladder_coordinator_pump(&c,106) && !completed && cancellations==1,"cancelled full selection delivered");
    no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,904,0,ids,400,104),"large selection");
    for(i=0;i<3;i++) {
        fixture_reply(argv[1],c.jobs[0].worker_id,0);CHECK(!av_ladder_coordinator_pump(&c,105+i*2),"partial completion");
        worker=c.jobs[0].worker_id;fixture_reply(argv[1],worker,1);put32(net(worker)->packet,12,351);
        CHECK(!av_ladder_coordinator_pump(&c,106+i*2) && !completed,"drift completed ticket");
        if(i<2) CHECK(c.jobs[0].restarts==i+1 && net(c.jobs[0].worker_id)->request.selected[0]==own-199,"retry mixed/skipped old rows");
    }
    CHECK(c.last_error==AV_LADDER_BAD_REPLY && abandoned==1,"drift retry budget missing");no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,905,0,ids,400,104),"large selection");
    fixture_reply(argv[1],c.jobs[0].worker_id,0);CHECK(!av_ladder_coordinator_pump(&c,105),"partial completion");
    fail_submit=1;fixture_reply(argv[1],c.jobs[0].worker_id,1);
    CHECK(!av_ladder_coordinator_pump(&c,106) && !completed && abandoned==1,"next-batch submit failure retained rows");no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,906,0,ids,400,104),"large selection");
    CHECK(!av_ladder_coordinator_pump(&c,12104) && !completed && cancellations==1,"per-batch deadline missing");no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,907,0,ids,400,104),"large selection");
    fixture_reply(argv[1],c.jobs[0].worker_id,0);av_ladder_coordinator_pump(&c,105);
    c.jobs[0].batch_started=60104;
    CHECK(!av_ladder_coordinator_pump(&c,60104) && !completed,"whole-selection deadline missing");no_work();scenarios++;
    reset();seed(100);CHECK(av_ladder_coordinator_selection(&c,908,0,ids,400,104),"large selection");
    av_ladder_coordinator_detach(&c);no_work();CHECK(!av_ladder_coordinator_pump(&c,105),"detached large selection delivered");scenarios++;
    printf("{\"coordinatorScenarios\":%u,\"nativeHookInstalled\":false,\"networkAndNativeCallbacksSimulated\":true}\n",scenarios);
    return 0;
}
