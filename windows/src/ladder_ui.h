#ifndef AWESOMEVER_LADDER_UI_H
#define AWESOMEVER_LADDER_UI_H
#include <stdint.h>
/* Only called on the verified owned game's thread, with the pinned adapter.
 * Current legacy menu requests become new-MM/current private requests; new-MM
 * archive requests retain their explicit season. The native history uses only
 * private seasons 1..N, without changing the old official selector or cache.
 * Population remains truthful. The same transaction blocks the original
 * platform upload implementation, including retained/direct entry calls. */
/* static_isolation comes only from the delivery's verified on-disk hash.
 * With the persistent variant, stopping restores the blocked upload baseline. */
int av_ladder_ui_install(uintptr_t image,int static_isolation);
/* Read-only preparation; installation rechecks all sites on the owned frame. */
int av_ladder_ui_validate(uintptr_t image,int static_isolation);
int av_ladder_ui_restore(void);
#endif
