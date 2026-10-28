#ifndef AWESOMEVER_LADDER_BRIDGE_H
#define AWESOMEVER_LADDER_BRIDGE_H
#include "ladder_coordinator.h"
#ifdef AV_LADDER_BRIDGE_DLL
#define AV_BRIDGE_API __declspec(dllexport)
#else
#define AV_BRIDGE_API
#endif
typedef struct AvLadderBridge AvLadderBridge;
/* Verified window bootstrap then one guarded native-frame handoff, outside
 * DllMain. Ordinary player credentials
 * are copied by the existing worker, never embedded in the DLL. No hook is
 * installed by these entry points; the later vtable bridge must call them. */
AV_BRIDGE_API AvLadderBridge *av_ladder_bridge_open(const AvLadderTransport *);
AV_BRIDGE_API int av_ladder_bridge_expect_table(AvLadderBridge *,const uint32_t [16]);
AV_BRIDGE_API int av_ladder_bridge_restore_replaced_manager(AvLadderBridge *);
AV_BRIDGE_API void *av_ladder_bridge_ranking(AvLadderBridge *);
AV_BRIDGE_API int av_ladder_bridge_static_isolation(AvLadderBridge *);
AV_BRIDGE_API int av_ladder_bridge_identity_matches(AvLadderBridge *);
AV_BRIDGE_API int av_ladder_bridge_claim_frame(AvLadderBridge *,uintptr_t);
AV_BRIDGE_API int av_ladder_bridge_metadata(AvLadderBridge *,uint32_t,AvLadderSeasonMetadata *);
AV_BRIDGE_API int av_ladder_bridge_metadata_read(AvLadderBridge *,uint32_t,AvLadderSeasonMetadata *);
AV_BRIDGE_API int av_ladder_bridge_request(AvLadderBridge *,uint32_t,const AvLadderRequest *);
AV_BRIDGE_API int av_ladder_bridge_selection(AvLadderBridge *,uint32_t,uint32_t,const uint64_t *,uint32_t);
AV_BRIDGE_API int av_ladder_bridge_frame_work(AvLadderBridge *,AvLadderSeasonMetadata *);
AV_BRIDGE_API int av_ladder_bridge_pump(AvLadderBridge *);
/* Detach/cancel native work on the game thread first. Only afterward stop on
 * a separate control thread; a timeout retains the handle for another stop.
 * This avoids a potentially 12-second worker join inside a running frame. */
AV_BRIDGE_API int av_ladder_bridge_detach(AvLadderBridge *);
AV_BRIDGE_API int av_ladder_bridge_stop(AvLadderBridge *);
#endif
