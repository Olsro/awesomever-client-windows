#ifndef AWESOMEVER_LADDER_WORKER_H
#define AWESOMEVER_LADDER_WORKER_H
#include "ladder_transport.h"
#if defined(AV_LADDER_STATIC)
#define AV_WORKER_API __declspec(dllexport)
#elif defined(AV_LADDER_BUILD_DLL)
#define AV_WORKER_API __declspec(dllexport)
#else
#define AV_WORKER_API __declspec(dllimport)
#endif
/* Opaque adapter-owned state. No native game object is touched by this worker.
 * All result delivery is by bounded copy into the caller's buffer; that caller
 * must construct/clone game-owned entries on the game thread.
 */
typedef struct AvLadderWorker AvLadderWorker;
AV_WORKER_API AvLadderWorker *av_ladder_worker_start(const AvLadderTransport *config);
AV_WORKER_API uint32_t av_ladder_worker_submit(AvLadderWorker *worker,const AvLadderRequest *request);
/* 0=pending, 1=completed (inspect error), -1=unknown/cancelled. */
AV_WORKER_API int av_ladder_worker_poll(AvLadderWorker *worker,uint32_t request_id,
    uint8_t packet[AV_LADDER_MAX_PACKET],size_t *length,long *status,int *error);
AV_WORKER_API int av_ladder_worker_cancel(AvLadderWorker *worker,uint32_t request_id);
/* Control/shutdown thread only. Returns 0 if the bounded wait expires; retain
 * the handle and retry later. Never free while a network worker is still live.
 */
AV_WORKER_API int av_ladder_worker_stop(AvLadderWorker *worker);
#endif
