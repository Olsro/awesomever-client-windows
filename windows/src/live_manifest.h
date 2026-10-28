#ifndef AV_LIVE_MANIFEST_H
#define AV_LIVE_MANIFEST_H
#include <stdint.h>
int av_live_manifest_install(uintptr_t image);
void av_live_manifest_admission(int ready);
#endif
