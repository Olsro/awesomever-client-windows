#ifndef AWESOMEVER_LADDER_COORDINATOR_H
#define AWESOMEVER_LADDER_COORDINATOR_H
#include "ladder_transport.h"
#include "ladder_selection.h"

/* All calls, including the network-result pump, belong to one game thread.
 * Network callbacks submit/poll/cancel bounded copies and never native objects.
 * The native callbacks must enforce that thread and actual ticket lifetime. */
#define AV_COORDINATOR_JOBS 31
#define AV_COORDINATOR_SEASONS 8
typedef struct {
    void *network,*native;
    uint32_t (*submit)(void *,const AvLadderRequest *);
    int (*poll)(void *,uint32_t,uint8_t *,size_t *,int *);
    void (*cancel)(void *,uint32_t);
    uint64_t (*capture)(void *,uint32_t,const AvLadderRequest *);
    int (*pending)(void *,uint64_t);
    int (*complete)(void *,uint64_t,const uint8_t *,size_t);
    void (*abandon)(void *,uint64_t);
    uint64_t (*capture_selection)(void *,uint32_t,uint32_t,const uint64_t *,uint32_t);
    int (*selection_next)(void *,uint64_t,AvLadderRequest *);
    int (*selection_append)(void *,uint64_t,const uint8_t *,size_t);
    int (*selection_restart)(void *,uint64_t);
} AvLadderCoordinatorOps;
typedef struct {
    uint32_t season,population,flags,received_at;
    uint64_t as_of;
    int valid;
} AvLadderSeasonMetadata;
typedef struct {
    uint32_t worker_id,ticket_id,started_at;
    uint64_t lease;
    uint32_t batch_started,restarts;int selection;
} AvLadderCoordinatorJob;
typedef struct {
    AvLadderCoordinatorOps ops;
    uint64_t own_id;
    uint32_t current_season,metadata_id,metadata_started,metadata_target;
    uint32_t retry_at,last_now;
    int retry_pending,active,last_error;
    AvLadderSeasonMetadata seasons[AV_COORDINATOR_SEASONS];
    AvLadderCoordinatorJob jobs[AV_COORDINATOR_JOBS];
    uint8_t packet[AV_LADDER_MAX_PACKET];
} AvLadderCoordinator;
int av_ladder_coordinator_init(AvLadderCoordinator *,uint64_t,const AvLadderCoordinatorOps *);
/* season=0 resolves current. A successful empty season is ready with population
 * zero, never fabricated players. Missing/stale metadata triggers a single
 * asynchronous read; callers return not-ready and retry on later updates. */
int av_ladder_coordinator_metadata(AvLadderCoordinator *,uint32_t,uint32_t,AvLadderSeasonMetadata *);
/* Read-only public season/population snapshot. Never submits or authorizes a
 * request. Returns false when a refresh must be scheduled through metadata(). */
int av_ladder_coordinator_metadata_read(AvLadderCoordinator *,uint32_t,uint32_t,AvLadderSeasonMetadata *);
/* The caller has checked metadata readiness before creating this native ticket.
 * Current requests are pinned to that resolved private season before capture. */
int av_ladder_coordinator_request(AvLadderCoordinator *,uint32_t,const AvLadderRequest *,uint32_t);
int av_ladder_coordinator_selection(AvLadderCoordinator *,uint32_t,uint32_t,const uint64_t *,uint32_t,uint32_t);
/* Read-only scheduling check: never submits, polls, delivers or authenticates.
 * Returns cached current metadata only while fresh; pending work is immediate. */
int av_ladder_coordinator_frame_work(AvLadderCoordinator *,uint32_t,AvLadderSeasonMetadata *);
int av_ladder_coordinator_pump(AvLadderCoordinator *,uint32_t);
void av_ladder_coordinator_detach(AvLadderCoordinator *);
#endif
