#ifndef AV_ACHIEVEMENT_CACHE_H
#define AV_ACHIEVEMENT_CACHE_H
#include <stdint.h>
int av_achievement_cache_install(uintptr_t image);
void av_achievement_cache_reset(void);
int av_achievement_cache_start(uintptr_t steam_library);
void av_achievement_cache_stop(void);
void av_achievement_cache_user(uint64_t platform_id);
#endif
