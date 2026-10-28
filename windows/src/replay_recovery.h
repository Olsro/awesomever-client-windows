#ifndef AWESOMEVER_REPLAY_RECOVERY_H
#define AWESOMEVER_REPLAY_RECOVERY_H
#include <stdint.h>
int av_replay_recovery_install(uintptr_t image);
#ifdef AV_REPLAY_RECOVERY_TEST
void av_replay_recovery_test_tick(uintptr_t uploader,uint64_t now);
#endif
#endif
