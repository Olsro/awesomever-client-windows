#ifndef AV_LADDER_OWNED_IMAGE_H
#define AV_LADDER_OWNED_IMAGE_H
#include <wchar.h>
/* 0 refuses; 1 is the pinned original with bounded HTTPS endpoint changes;
 * 2 is an exact, separately pinned historical static-isolation test image. */
int av_ladder_owned_image(const wchar_t *path);
#endif
