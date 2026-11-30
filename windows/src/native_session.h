#ifndef AV_NATIVE_SESSION_H
#define AV_NATIVE_SESSION_H
/* AwesomEver module (implementation in native_session.c): keeps the login
 * state (certificate, lease times, renewal deadlines) so the player
 * certificate stays valid while you play. */
#include "native_auth_transport.h"
typedef struct AvNativeSession AvNativeSession;
enum { AV_SESSION_IDLE=-1 };
/* One worker owns the session. begin/complete delimit asynchronous work, so
 * neither Steam callbacks nor the game thread need to block for HTTPS. The
 * worker must serialize all calls, including credential exports. */
typedef struct {
    uint64_t sequence;
    enum AvAuthOperation operation;
    char csr[AV_NATIVE_PEM_CAPACITY],player_key[44],fingerprint[65];
} AvSessionRequest;
typedef struct {
    int initialized,pending,requires_recovery,admission_ready;
    int64_t certificate_expires,lease_expires;
    uint64_t generation;
} AvSessionSnapshot;
AvNativeSession *av_session_new(int64_t now_ms);
void av_session_free(AvNativeSession *session);
int av_session_due(const AvNativeSession *session,int64_t now_ms);
int av_session_begin(AvNativeSession *session,int64_t now_ms,AvSessionRequest *request);
int av_session_needs_ticket(enum AvAuthOperation operation);
/* Worker-owned local SDK interruption, not a fabricated server refusal.
 * Invalidates pending work and admission but preserves the RSA identity,
 * authority and player key. Fresh Steam recovery/renewal is mandatory. */
int av_session_rebind(AvNativeSession *session,int64_t now_ms);
/* The caller's corrected clock moved by delta milliseconds. */
void av_session_shift(AvNativeSession *session,int64_t delta);
/* Pass only the result of the authenticated transport for this request. On
 * return 1, a ticket-bearing operation's SDK candidate can become active;
 * only then may its predecessor handle be cancelled. On return 0, discard
 * that candidate. Late/stale completions never affect a newer request.
 * Network failure/5xx never extends or deletes the last confirmed lease. */
int av_session_complete(AvNativeSession *session,const AvSessionRequest *request,
    int transport_result,long http_status,const AvAuthReply *reply,int64_t now_ms);
AvSessionSnapshot av_session_snapshot(const AvNativeSession *session,int64_t now_ms);
/* Coherent credential copy for TLS/Ladder handoff, only while the last
 * confirmed lease permits admission. All outputs are erased on failure and
 * must be erased by the consumer after use. Rotation grants no new lease. */
int av_session_credentials(AvNativeSession *session,int64_t now_ms,
    char certificate[AV_NATIVE_PEM_CAPACITY],char key[AV_NATIVE_PEM_CAPACITY],char player_key[44]);
#endif
