#ifndef AV_OVERLAY_POSITION_H
#define AV_OVERLAY_POSITION_H
#include <stdint.h>
int av_overlay_position_install(uintptr_t image);
int av_overlay_position_start(uintptr_t steam_library);
void av_overlay_position_reset(void);
void av_overlay_position_stop(void);
#endif
