#ifndef AV_SYSTEM_ANNOUNCEMENT_H
#define AV_SYSTEM_ANNOUNCEMENT_H
#include <stdint.h>
#include <stddef.h>
/* A bounded, validated operation-6 frame; no roster member is fabricated. */
const char *av_announcement_author(const unsigned char *frame,size_t size);
int av_system_announcement_install(uintptr_t image);
#endif
