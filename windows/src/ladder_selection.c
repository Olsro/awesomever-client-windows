/* AwesomEver module: keeps your league selections as bounded, checked lists.
 */
#include "ladder_selection.h"
#include <limits.h>
#include <string.h>

size_t av_ladder_selection_bytes(uint32_t count) {
    if(!count || count>AV_LADDER_MAX_SELECTION) return 0;
    return sizeof(AvLadderSelection)+((count+99)/100)*sizeof(AvNativeLadderView);
}
static void sift_ids(uint64_t *ids,uint32_t root,uint32_t size) {
    uint64_t value=ids[root];uint32_t child;
    while(root<size/2) {
        child=root*2+1;
        if(child+1<size && ids[child]<ids[child+1]) child++;
        if(value>=ids[child]) break;
        ids[root]=ids[child];root=child;
    }
    ids[root]=value;
}
static void sort_ids(uint64_t *ids,uint32_t count) {
    uint32_t i;uint64_t value;
    for(i=count/2;i;i--) sift_ids(ids,i-1,count);
    for(i=count;i>1;i--) {
        value=ids[0];ids[0]=ids[i-1];ids[i-1]=value;sift_ids(ids,0,i-1);
    }
}
int av_ladder_selection_init(AvLadderSelection *s,size_t bytes,uint32_t base,
    uint64_t own,uint32_t season,const uint64_t *ids,uint32_t count) {
    uint32_t i,unique=0;size_t required=av_ladder_selection_bytes(count);
    if(!s || !ids || !required || bytes!=required || base<0x10000 || base%4 ||
       (uint64_t)base+bytes>UINT32_MAX || !season || season>INT32_MAX ||
       own<UINT64_C(10000000000000000) || own>=UINT64_C(100000000000000000)) return 0;
    for(i=0;i<count;i++)
        if(ids[i]<UINT64_C(10000000000000000) || ids[i]>=UINT64_C(100000000000000000)) return 0;
    memset(s,0,bytes);s->base=base;s->own_id=own;s->season=season;
    s->frame_capacity=(count+99)/100;
    memcpy(s->identities,ids,count*sizeof(*ids));sort_ids(s->identities,count);
    for(i=0;i<count;i++) if(!unique || s->identities[i]!=s->identities[unique-1])
        s->identities[unique++]=s->identities[i];
    s->selected_count=unique;return 1;
}
int av_ladder_selection_next(const AvLadderSelection *s,AvLadderRequest *q) {
    uint32_t count;
    if(q) memset(q,0,sizeof(*q));
    if(!s || !q || s->failed || s->finished || s->offset>=s->selected_count) return 0;
    count=s->selected_count-s->offset;if(count>100) count=100;
    q->season=s->season;q->from=1;q->limit=1;q->kind=AV_LADDER_SELECTED;q->selected_count=count;
    memcpy(q->selected,s->identities+s->offset,count*sizeof(*q->selected));return 1;
}
static const AvNativeEntry32 *entry(const AvLadderSelection *s,uint32_t code) {
    return &s->frames[code/100].entries[code%100];
}
static void sift_rows(AvLadderSelection *s,uint32_t root,uint32_t size) {
    uint32_t value=s->pointers[root],child;
    while(root<size/2) {
        child=root*2+1;
        if(child+1<size && entry(s,s->pointers[child])->rank<entry(s,s->pointers[child+1])->rank) child++;
        if(entry(s,value)->rank>=entry(s,s->pointers[child])->rank) break;
        s->pointers[root]=s->pointers[child];root=child;
    }
    s->pointers[root]=value;
}
static void sort_rows(AvLadderSelection *s) {
    uint32_t i,value;
    for(i=s->row_count/2;i;i--) sift_rows(s,i-1,s->row_count);
    for(i=s->row_count;i>1;i--) {
        value=s->pointers[0];s->pointers[0]=s->pointers[i-1];s->pointers[i-1]=value;sift_rows(s,0,i-1);
    }
}
static uint32_t points(const AvNativeEntry32 *e) {
    uint32_t i,value=0;
    for(i=0;i<e->displayed_points.length;i++) value=value*10+e->displayed_points.storage[i]-'0';
    return value;
}
int av_ladder_selection_append(AvLadderSelection *s,const uint8_t *packet,size_t length) {
    AvLadderRequest q;AvLadderSnapshot snapshot;uint32_t i,base,frame,previous_rank=0,previous_points=UINT32_MAX;
    if(!av_ladder_selection_next(s,&q)) return -2;
    if(!av_ladder_reply_matches(packet,length,s->own_id,&q) ||
       !av_ladder_decode(packet,length,&snapshot) || s->frame_count>=s->frame_capacity) {
        s->failed=1;return -2;
    }
    if(s->frame_count && (snapshot.population!=s->population ||
       snapshot.own_rank!=s->own_rank || snapshot.own_points!=s->own_points ||
       snapshot.own_league!=s->own_league || (snapshot.flags&3)!=s->flags || snapshot.as_of<s->as_of)) {
        s->failed=1;return -3;
    }
    if(!s->frame_count) {
        s->population=snapshot.population;s->own_rank=snapshot.own_rank;
        s->own_points=snapshot.own_points;s->own_league=snapshot.own_league;s->flags=snapshot.flags&3;
    }
    frame=s->frame_count;base=s->base+(uint32_t)offsetof(AvLadderSelection,frames)+frame*sizeof(AvNativeLadderView);
    if(!av_ladder_native_view(packet,length,base,&s->frames[frame])) {s->failed=1;return -2;}
    for(i=0;i<snapshot.count;i++) s->pointers[s->row_count++]=frame*100+i;
    s->frame_count++;s->offset+=q.selected_count;s->as_of=snapshot.as_of;
    if(s->offset<s->selected_count) return 0;
    sort_rows(s);
    for(i=0;i<s->row_count;i++) {
        const AvNativeEntry32 *e=entry(s,s->pointers[i]);uint32_t score=points(e);
        if(e->rank<=previous_rank || score>previous_points) {s->failed=1;return -3;}
        previous_rank=e->rank;previous_points=score;
    }
    for(i=0;i<s->row_count;i++) {
        uint32_t code=s->pointers[i];
        s->pointers[i]=s->base+(uint32_t)offsetof(AvLadderSelection,frames)+
            (code/100)*sizeof(AvNativeLadderView)+(uint32_t)offsetof(AvNativeLadderView,entries)+(code%100)*sizeof(AvNativeEntry32);
    }
    s->vector.begin=s->base+(uint32_t)offsetof(AvLadderSelection,pointers);
    s->vector.end=s->vector.begin+4*s->row_count;s->vector.capacity=s->vector.end;
    s->finished=1;return 1;
}
int av_ladder_selection_restart(AvLadderSelection *s) {
    if(!s || !s->failed || s->finished) return 0;
    memset(&s->vector,0,sizeof(s->vector));memset(s->pointers,0,sizeof(s->pointers));
    memset(s->frames,0,s->frame_capacity*sizeof(AvNativeLadderView));
    s->as_of=0;s->population=s->own_rank=s->own_points=s->own_league=s->flags=0;
    s->offset=s->frame_count=s->row_count=0;s->failed=0;return 1;
}
const AvNativeVector32 *av_ladder_selection_vector(const AvLadderSelection *s) {
    return s && s->finished && !s->failed?&s->vector:NULL;
}
