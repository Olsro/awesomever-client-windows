#ifndef AV_NATIVE_RUNTIME_H
#define AV_NATIVE_RUNTIME_H
#include "native_session.h"
#include "native_steam_tickets.h"
typedef struct AvNativeRuntime AvNativeRuntime;
typedef struct {
    AvSessionSnapshot session;
    uint64_t completed;
    int operation,result;
    long http_status;
    int stopped,paused;
} AvRuntimeSnapshot;
/* Start outside loader lock on the initialized game's Steam callback thread.
 * Configuration bytes are copied. Only one runtime may exist per process.
 * RSA, HTTPS and session mutations run on its worker; the game owns Steam. */
AvNativeRuntime *av_runtime_start(const wchar_t *directory,HMODULE steam,
                                 const AvAuthTransport *config);
/* Call after the game's normal SteamAPI_RunCallbacks, on the starting thread.
 * This never waits for the network or pumps/initializes/shuts down Steam. */
int av_runtime_tick(AvNativeRuntime *runtime);
enum {AV_RUNTIME_RETRY=0,AV_RUNTIME_RESUMED=1,AV_RUNTIME_DIFFERENT_ACCOUNT=-1};
/* On the SDK owner thread, pause BEFORE SteamAPI_Shutdown; resume only AFTER
 * SteamAPI_Init succeeds. Pause cancels owned SDK handles and clears admission
 * immediately, retaining the worker's key/session. Resume compares the real
 * Steam ID; a different account requires stop/destroy and a new runtime. */
int av_runtime_pause(AvNativeRuntime *runtime);
int av_runtime_resume(AvNativeRuntime *runtime,const wchar_t *directory,HMODULE steam);
/* Any consumer thread may obtain one coherent snapshot. No pointers into
 * the session/worker escape. Consumers erase copied credentials after use.
 * Lifetime owner must quiesce readers before destroy. */
AvRuntimeSnapshot av_runtime_snapshot(AvNativeRuntime *runtime);
int av_runtime_credentials(AvNativeRuntime *runtime,
    char certificate[AV_NATIVE_PEM_CAPACITY],char key[AV_NATIVE_PEM_CAPACITY],char player_key[44]);
uint64_t av_runtime_platform_id(AvNativeRuntime *runtime);
/* Epochs are unique across runtime lifetimes in this process. A zero epoch
 * means no admission. Bound copies and checks are coherent under one lock. */
uint64_t av_runtime_admission_epoch(AvNativeRuntime *runtime,uint64_t expected_platform_id);
int av_runtime_bound_credentials(AvNativeRuntime *runtime,uint64_t expected_platform_id,
    char certificate[AV_NATIVE_PEM_CAPACITY],char key[AV_NATIVE_PEM_CAPACITY],char player_key[44],uint64_t *epoch);
/* Owner-thread asynchronous shutdown: stop clears admission immediately and
 * unregisters/cancels its own SDK tickets before the game shuts down Steam;
 * destroy returns zero while a bounded network request finishes. Never
 * unload code/Steam or destroy the runtime until destroy returns one. */
int av_runtime_stop(AvNativeRuntime *runtime);
int av_runtime_destroy(AvNativeRuntime *runtime);
/* Server time in Unix seconds, only once a PC clock error has been measured
 * from a bootstrap Date header (0 otherwise). Callable from any thread. */
int av_runtime_server_seconds(int64_t *seconds);
#endif
