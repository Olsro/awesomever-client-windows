#ifndef AV_WS_RECOVERY_H
#define AV_WS_RECOVERY_H
#include <stdint.h>
/* Transport waiting time only. This never extends a certificate or Steam lease.
 * This is independent of the operator's rejoin window. The separate guarded
 * cloud-match adapter preserves an already running online world at this
 * timeout; menus/loading retain the bounded callback. Install before entry. */
#define AV_WS_RECOVERY_SECONDS 300.0f
#define AV_WS_TIMEOUT_RVA 0x3236a0u
#define AV_WS_TIMEOUT_OPERAND_OFFSET 0x12u
#define AV_WS_ORIGINAL_THRESHOLD_RVA 0xbb2f2cu
int av_ws_recovery_install(uintptr_t image);
#endif
