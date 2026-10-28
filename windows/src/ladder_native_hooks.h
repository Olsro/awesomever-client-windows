#ifndef AWESOMEVER_LADDER_NATIVE_HOOKS_H
#define AWESOMEVER_LADDER_NATIVE_HOOKS_H
#include "ladder_bridge.h"
#ifdef AV_NATIVE_HOOKS_DLL
#define AV_HOOK_API __declspec(dllexport)
#else
#define AV_HOOK_API
#endif
/* Prepare the aligned ranking vtable after private metadata and current Steam
 * identity are verified. Executable code changes wait for the verified native
 * frame; callers must arm ownership and observe code_state before acceptance.
 * The approved original destructor, clock and friend-ticket factory remain.
 * This installer still requires full selected-vector/UI acceptance before
 * deployment. Full selections are bounded at 10,000 input identities, served
 * in <=100-identity reads and completed once without truncation. */
AV_HOOK_API int av_ladder_hooks_install(AvLadderBridge *);
AV_HOOK_API int av_ladder_hooks_uninstall(AvLadderBridge *);
/* Publish only after bootstrap has finished using the bridge. The callback
 * runs on the verified frame thread and may detach; zero stops this update. */
AV_HOOK_API int av_ladder_hooks_arm_frame(AvLadderBridge *,int (*)(void));
AV_HOOK_API int av_ladder_hooks_claim_frame(AvLadderBridge *,uintptr_t);
AV_HOOK_API int av_ladder_hooks_frame_owner(AvLadderBridge *);
/* Code state: -1 apply failed, 0 awaiting verified frame, 1 applied. */
AV_HOOK_API int av_ladder_hooks_code_state(AvLadderBridge *);
/* Cancel only a prepared/unclaimed bootstrap, on its original owner thread.
 * A CAS excludes concurrent frame ownership before any detach/free. */
AV_HOOK_API int av_ladder_hooks_cancel_bootstrap(AvLadderBridge *);
/* Bounded diagnostics: schema, accepted/rejected update and metadata counts,
 * last mode/season, request counts, scope failures, last population and league
 * rebuild count (word 11). No
 * ticket, thread, account, player-name or credential values are exposed. */
AV_HOOK_API extern volatile uint32_t av_ladder_hook_diagnostics[12];
int av_ladder_hooks_installed_for(AvLadderBridge *);
#endif
