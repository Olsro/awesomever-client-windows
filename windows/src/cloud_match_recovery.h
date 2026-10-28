#ifndef AV_CLOUD_MATCH_RECOVERY_H
#define AV_CLOUD_MATCH_RECOVERY_H
#include <stdint.h>
/* A cloud transport timeout alone must not terminate an already running P2P
 * match. Install only before the pinned owned game's entry point runs. */
int av_cloud_match_recovery_install(uintptr_t image);
#endif
