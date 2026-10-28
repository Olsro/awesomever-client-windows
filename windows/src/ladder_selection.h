#ifndef AWESOMEVER_LADDER_SELECTION_H
#define AWESOMEVER_LADDER_SELECTION_H
#include "ladder_native_view.h"
#include "ladder_transport.h"

/* Full native friend selections use disjoint <=100-identity network reads.
 * All borrowed entries stay adapter-owned until one final original game copy.
 * There is no partial native ticket and no worker access to these objects. */
#define AV_LADDER_MAX_SELECTION 10000u
typedef struct {
    AvNativeVector32 vector;
    uint32_t pointers[AV_LADDER_MAX_SELECTION];
    uint64_t identities[AV_LADDER_MAX_SELECTION];
    uint64_t own_id,as_of;
    uint32_t base,season,population,own_rank,own_points,own_league,flags;
    uint32_t selected_count,offset,frame_count,row_count,frame_capacity;
    int failed,finished;
    AvNativeLadderView frames[];
} AvLadderSelection;
size_t av_ladder_selection_bytes(uint32_t input_count);
int av_ladder_selection_init(AvLadderSelection *,size_t,uint32_t,uint64_t,
    uint32_t,const uint64_t *,uint32_t);
int av_ladder_selection_next(const AvLadderSelection *,AvLadderRequest *);
/* 0=validated batch retained, 1=entire sorted selection ready,
 * -2=invalid/mismatched reply, -3=live standings drift requiring a full retry.
 * A retry clears all borrowed rows, never keeps a mixture of old/new batches.
 * Live reads are individual snapshots, not a frozen whole-season transaction. */
int av_ladder_selection_append(AvLadderSelection *,const uint8_t *,size_t);
int av_ladder_selection_restart(AvLadderSelection *);
const AvNativeVector32 *av_ladder_selection_vector(const AvLadderSelection *);
#endif
