/* AwesomEver module: decides when the displayed ranking is stale and when to refresh it, with bounded retries.
 */
#include "ladder_coordinator.h"
#include <limits.h>
#include <string.h>

#define REFRESH_MS 10000u
#define STALE_MS 30000u
#define REQUEST_MS 12000u
#define RETRY_MS 1000u
#define SELECTION_MS 60000u
static AvLadderSeasonMetadata *find_season(AvLadderCoordinator *c,uint32_t season) {
    unsigned i;
    if(!season) season=c->current_season;
    for(i=0;i<AV_COORDINATOR_SEASONS;i++)
        if(c->seasons[i].valid && c->seasons[i].season==season) return &c->seasons[i];
    return NULL;
}
static int fresh(const AvLadderSeasonMetadata *s,uint32_t now) {
    return s && ((s->flags&1) || now-s->received_at<STALE_MS);
}
static void remember(AvLadderCoordinator *c,const AvLadderSnapshot *s,uint32_t now,int current) {
    unsigned i,chosen=AV_COORDINATOR_SEASONS;uint32_t age=0;
    AvLadderSeasonMetadata *existing=find_season(c,s->season);
    if(existing) {
        if(s->as_of<existing->as_of) return;
        chosen=(unsigned)(existing-c->seasons);
    } else {
        for(i=0;i<AV_COORDINATOR_SEASONS;i++) if(!c->seasons[i].valid) {chosen=i;break;}
        if(chosen==AV_COORDINATOR_SEASONS) for(i=0;i<AV_COORDINATOR_SEASONS;i++) {
            AvLadderSeasonMetadata *candidate=&c->seasons[i];
            if(candidate->season!=c->current_season &&
                (chosen==AV_COORDINATOR_SEASONS || now-candidate->received_at>=age)) {
                chosen=i;age=now-candidate->received_at;
            }
        }
    }
    if(chosen==AV_COORDINATOR_SEASONS) return;
    c->seasons[chosen]=(AvLadderSeasonMetadata){s->season,s->population,s->flags&3,now,s->as_of,1};
    if(current) c->current_season=s->season;
}
static void metadata_query(AvLadderCoordinator *c,uint32_t season,uint32_t now) {
    AvLadderRequest q;
    if(c->metadata_id || (c->retry_pending && now-c->retry_at<RETRY_MS)) return;
    memset(&q,0,sizeof(q));q.season=season;q.from=1;q.limit=1;
    c->metadata_id=c->ops.submit(c->ops.network,&q);
    if(c->metadata_id) {
        c->metadata_started=now;c->metadata_target=season;c->retry_pending=0;
    } else {c->retry_at=now;c->retry_pending=1;}
}
int av_ladder_coordinator_init(AvLadderCoordinator *c,uint64_t own,const AvLadderCoordinatorOps *ops) {
    if(!c || !ops || own<UINT64_C(10000000000000000) || own>=UINT64_C(100000000000000000) ||
       !ops->submit || !ops->poll || !ops->cancel || !ops->capture || !ops->pending ||
       !ops->complete || !ops->abandon) return 0;
    memset(c,0,sizeof(*c));c->ops=*ops;c->own_id=own;c->active=1;return 1;
}
int av_ladder_coordinator_metadata_read(AvLadderCoordinator *c,uint32_t season,uint32_t now,AvLadderSeasonMetadata *out) {
    AvLadderSeasonMetadata *s;
    if(out) memset(out,0,sizeof(*out));
    if(!c || !c->active || !out || season>INT32_MAX) return 0;
    s=find_season(c,season);
    if(!fresh(s,now)) return 0;
    if(!(s->flags&1) && now-s->received_at>=REFRESH_MS && !c->metadata_id &&
       !(c->retry_pending && now-c->retry_at<RETRY_MS)) return 0;
    *out=*s;return 1;
}
int av_ladder_coordinator_metadata(AvLadderCoordinator *c,uint32_t season,uint32_t now,AvLadderSeasonMetadata *out) {
    AvLadderSeasonMetadata *s;
    if(out) memset(out,0,sizeof(*out));
    if(!c || !c->active || !out || season>INT32_MAX) return 0;
    c->last_now=now;s=find_season(c,season);
    if(!s || (!(s->flags&1) && now-s->received_at>=REFRESH_MS)) metadata_query(c,season,now);
    if(!fresh(s,now)) return 0;
    *out=*s;return 1;
}
int av_ladder_coordinator_request(AvLadderCoordinator *c,uint32_t ticket,const AvLadderRequest *request,uint32_t now) {
    AvLadderRequest q;AvLadderSeasonMetadata metadata;unsigned i;uint64_t lease;uint32_t worker;
    if(!c || !c->active || !av_ladder_request_valid(request) ||
       !av_ladder_coordinator_metadata(c,request->season,now,&metadata)) return 0;
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(c->jobs[i].lease && c->jobs[i].ticket_id==ticket) return 0;
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(!c->jobs[i].lease) break;
    if(i==AV_COORDINATOR_JOBS) return 0;
    q=*request;q.season=metadata.season;
    lease=c->ops.capture(c->ops.native,ticket,&q);if(!lease) return 0;
    worker=c->ops.submit(c->ops.network,&q);
    if(!worker) {c->ops.abandon(c->ops.native,lease);return 0;}
    c->jobs[i]=(AvLadderCoordinatorJob){.worker_id=worker,.ticket_id=ticket,.started_at=now,.lease=lease};return 1;
}
int av_ladder_coordinator_selection(AvLadderCoordinator *c,uint32_t ticket,uint32_t season,
    const uint64_t *ids,uint32_t count,uint32_t now) {
    AvLadderSeasonMetadata metadata;AvLadderRequest q;unsigned i;uint64_t lease;uint32_t worker;
    if(!c || !c->active || !ids || count<=100 || count>AV_LADDER_MAX_SELECTION ||
       !c->ops.capture_selection || !c->ops.selection_next || !c->ops.selection_append || !c->ops.selection_restart ||
       !av_ladder_coordinator_metadata(c,season,now,&metadata)) return 0;
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(c->jobs[i].lease && c->jobs[i].ticket_id==ticket) return 0;
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(!c->jobs[i].lease) break;
    if(i==AV_COORDINATOR_JOBS) return 0;
    lease=c->ops.capture_selection(c->ops.native,ticket,metadata.season,ids,count);if(!lease) return 0;
    if(!c->ops.selection_next(c->ops.native,lease,&q) || !(worker=c->ops.submit(c->ops.network,&q))) {
        c->ops.abandon(c->ops.native,lease);return 0;
    }
    c->jobs[i]=(AvLadderCoordinatorJob){.worker_id=worker,.ticket_id=ticket,.started_at=now,
        .lease=lease,.batch_started=now,.selection=1};return 1;
}
static void discard(AvLadderCoordinator *c,AvLadderCoordinatorJob *j) {
    c->ops.cancel(c->ops.network,j->worker_id);c->ops.abandon(c->ops.native,j->lease);
    memset(j,0,sizeof(*j));
}
int av_ladder_coordinator_frame_work(AvLadderCoordinator *c,uint32_t now,AvLadderSeasonMetadata *out) {
    unsigned i;AvLadderSeasonMetadata *s;
    if(out) memset(out,0,sizeof(*out));
    if(!c || !c->active || !out) return 0;
    s=find_season(c,0);if(fresh(s,now)) *out=*s;
    if(c->metadata_id) return 1;
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(c->jobs[i].lease) return 1;
    if(c->retry_pending && now-c->retry_at<RETRY_MS) return 0;
    return !s || (!(s->flags&1) && now-s->received_at>=REFRESH_MS);
}
int av_ladder_coordinator_pump(AvLadderCoordinator *c,uint32_t now) {
    unsigned i;int delivered=0,error,state;size_t length;
    if(!c || !c->active) return 0;
    c->last_now=now;
    if(c->metadata_id) {
        AvLadderRequest q;AvLadderSnapshot snapshot;
        error=AV_LADDER_UNAVAILABLE;length=0;
        state=c->ops.poll(c->ops.network,c->metadata_id,c->packet,&length,&error);
        if(state || now-c->metadata_started>=REQUEST_MS) {
            memset(&q,0,sizeof(q));q.season=c->metadata_target;q.from=1;q.limit=1;
            if(state==1 && error==AV_LADDER_OK && length<=sizeof(c->packet) &&
               av_ladder_reply_matches(c->packet,length,c->own_id,&q) &&
               av_ladder_decode(c->packet,length,&snapshot) &&
               (q.season || snapshot.season>=c->current_season)) {
                remember(c,&snapshot,now,!q.season);c->last_error=AV_LADDER_OK;c->retry_pending=0;
            } else {
                c->ops.cancel(c->ops.network,c->metadata_id);
                c->last_error=state==1 && error!=AV_LADDER_OK?error:AV_LADDER_BAD_REPLY;
                if(!state) c->last_error=AV_LADDER_UNAVAILABLE;
                c->retry_at=now;c->retry_pending=1;
            }
            c->metadata_id=0;memset(c->packet,0,sizeof(c->packet));
        }
    }
    for(i=0;i<AV_COORDINATOR_JOBS;i++) {
        AvLadderCoordinatorJob *j=&c->jobs[i];if(!j->lease) continue;
        if(c->ops.pending(c->ops.native,j->lease)!=1 ||
           now-j->started_at>=(j->selection?SELECTION_MS:REQUEST_MS) ||
           (j->selection && now-j->batch_started>=REQUEST_MS)) {
            discard(c,j);continue;
        }
        error=AV_LADDER_UNAVAILABLE;length=0;
        state=c->ops.poll(c->ops.network,j->worker_id,c->packet,&length,&error);
        if(state==1 && error==AV_LADDER_OK && length<=sizeof(c->packet)) {
            int result=j->selection?c->ops.selection_append(c->ops.native,j->lease,c->packet,length):
                c->ops.complete(c->ops.native,j->lease,c->packet,length);
            if(j->selection && (!result || (result==-3 && j->restarts<2 &&
                c->ops.selection_restart(c->ops.native,j->lease)))) {
                AvLadderRequest q;
                if(result==-3) j->restarts++;
                if(c->ops.selection_next(c->ops.native,j->lease,&q) &&
                   (j->worker_id=c->ops.submit(c->ops.network,&q))!=0) {
                    j->batch_started=now;memset(c->packet,0,sizeof(c->packet));continue;
                }
                result=-1;
            }
            if(result==1) delivered++;
            else c->last_error=(result==-2 || result==-3)?AV_LADDER_BAD_REPLY:AV_LADDER_UNAVAILABLE;
            c->ops.abandon(c->ops.native,j->lease);memset(j,0,sizeof(*j));
        } else if(state) {c->last_error=error;discard(c,j);}
        memset(c->packet,0,sizeof(c->packet));
    }
    return delivered;
}
void av_ladder_coordinator_detach(AvLadderCoordinator *c) {
    unsigned i;if(!c || !c->active) return;
    if(c->metadata_id) c->ops.cancel(c->ops.network,c->metadata_id);
    for(i=0;i<AV_COORDINATOR_JOBS;i++) if(c->jobs[i].lease) discard(c,&c->jobs[i]);
    memset(c,0,sizeof(*c));
}
