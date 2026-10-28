#ifndef AWESOMEVER_LADDER_NATIVE_DELIVERY_H
#define AWESOMEVER_LADDER_NATIVE_DELIVERY_H
#include "ladder_native_view.h"
#include "ladder_transport.h"
#ifdef AV_NATIVE_DELIVERY_DLL
#define AV_DELIVERY_API __declspec(dllexport)
#else
#define AV_DELIVERY_API
#endif

/* Build 3280710 only. Bootstrap belongs to the verified window thread; after
 * one guarded handoff, every native operation belongs to the game's platform
 * update thread. Never the transport worker, a loader or injection thread.
 * The ranking hook must supply the authenticated ordinary
 * player's bound platform identity; this component does not authenticate it.
 * No hook is installed here. */
typedef struct AvNativeDelivery AvNativeDelivery;
AV_DELIVERY_API AvNativeDelivery *av_ladder_delivery_open(uint64_t bound_platform_id);
/* Checked access for the scoped vtable installer, on the same game thread. */
AV_DELIVERY_API void *av_ladder_delivery_ranking(AvNativeDelivery *context);
/* File-hash-derived baseline: 0=original, 1=exact persistent isolation,
 * -1=invalid scope/thread. A foreign in-memory upload stub is never enough. */
AV_DELIVERY_API int av_ladder_delivery_static_isolation(AvNativeDelivery *context);
/* Original Steam context import and MSVC SteamUser calls: logged-on and fresh
 * GetSteamID must agree with the ordinary private player's bound identity.
 * This never replaces login/ownership checks and prints no identity. */
AV_DELIVERY_API int av_ladder_delivery_identity_matches(AvNativeDelivery *context);
/* One bootstrap-to-frame handoff, before any ticket capture. The original
 * platform update return site and unchanged scope must match. Later callers
 * remain restricted to the claimed frame thread. */
AV_DELIVERY_API int av_ladder_delivery_claim_frame(AvNativeDelivery *,uintptr_t);
/* Register the bridge-owned replacement table on the game thread immediately
 * before its separate atomic installation. Preserved slots (including Steam
 * clock and ownership/destruction functions) must exactly match the original.
 * This function does not modify the game object's vtable pointer. */
AV_DELIVERY_API int av_ladder_delivery_expect_table(AvNativeDelivery *context,
    const uint32_t replacement_table[16]);
/* Cleanup only: when the authoritative ranking object and our table are
 * unchanged but its manager was replaced, atomically restore the original
 * table without touching its new selector/manager. 1=restored, 0=not this
 * case, -1=unsafe restoration. Never grants a usable delivery context. */
AV_DELIVERY_API int av_ladder_delivery_restore_replaced_manager(AvNativeDelivery *);
/* Save the ticket object and request together before starting network work.
 * Returns an opaque one-time lease, or zero if no pending ticket is present. */
AV_DELIVERY_API uint64_t av_ladder_delivery_capture(AvNativeDelivery *context,
    uint32_t ticket_id,const AvLadderRequest *request);
/* Full selections retain bounded borrowed views outside the native ticket.
 * There are at most two simultaneous full selections per delivery context.
 * Each next request is <=100 identities; no original callback runs until the
 * final validated globally ordered vector exists. */
AV_DELIVERY_API uint64_t av_ladder_delivery_capture_selection(AvNativeDelivery *,
    uint32_t,uint32_t,const uint64_t *,uint32_t);
AV_DELIVERY_API int av_ladder_delivery_selection_next(AvNativeDelivery *,uint64_t,AvLadderRequest *);
AV_DELIVERY_API int av_ladder_delivery_selection_append(AvNativeDelivery *,uint64_t,const uint8_t *,size_t);
AV_DELIVERY_API int av_ladder_delivery_selection_restart(AvNativeDelivery *,uint64_t);
/* Recheck a captured ticket before polling/starting work. 1=pending,
 * 0=stale/cancelled, -1=wrong thread. Does not consume the lease. */
AV_DELIVERY_API int av_ladder_delivery_pending(AvNativeDelivery *context,uint64_t lease);
/* 1=delivered, 0=stale/cancelled/duplicate, -1=wrong thread/context,
 * -2=reply mismatch. A mismatch consumes the lease without touching the
 * native ticket, so it cannot be retried with untrusted partial rows. */
AV_DELIVERY_API int av_ladder_delivery_complete(AvNativeDelivery *context,
    uint64_t lease,const uint8_t *packet,size_t length);
AV_DELIVERY_API int av_ladder_delivery_cancel(AvNativeDelivery *context,uint64_t lease);
AV_DELIVERY_API int av_ladder_delivery_close(AvNativeDelivery *context);
#endif
