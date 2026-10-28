#ifndef AWESOMEVER_LADDER_LEAGUES_H
#define AWESOMEVER_LADDER_LEAGUES_H
#include "ladder_coordinator.h"
typedef struct {
    uintptr_t model;
    uint32_t season,population,refreshed_at;
} AvLadderLeagues;
/* Called only after the hook's frame/scope/Steam identity guards. Returns 2
 * after rebuilding, 1 if unchanged, 0 if the owned model cannot be verified. */
/* Read-only probe. True also means unknown/invalid, never permission to write. */
int av_ladder_leagues_needs_refresh(AvLadderLeagues *,uintptr_t,void *,const AvLadderSeasonMetadata *,uint32_t);
int av_ladder_leagues_refresh(AvLadderLeagues *,uintptr_t,void *,const AvLadderSeasonMetadata *,uint32_t);
#endif
