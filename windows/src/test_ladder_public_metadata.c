#include <stdio.h>
#include <stdlib.h>
/* Exercise the actual native hooks with a controlled bridge. */
#include "ladder_native_hooks.h"
#include "ladder_native_hooks.c"
#define CHECK(x) do {if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}} while(0)
static int public_ready=1,identity_ok=0,identity_calls,read_calls,metadata_calls,requests;
static unsigned char ranking_object[0x9c];
void *av_ladder_bridge_ranking(AvLadderBridge *b) {(void)b;return &ranking_object;}
int av_ladder_bridge_identity_matches(AvLadderBridge *b) {(void)b;identity_calls++;return identity_ok;}
int av_ladder_bridge_metadata_read(AvLadderBridge *b,uint32_t season,AvLadderSeasonMetadata *out) {
    (void)b;(void)season;read_calls++;memset(out,0,sizeof(*out));
    if(public_ready) *out=(AvLadderSeasonMetadata){1,42,0,0,0,1};
    return public_ready;
}
int av_ladder_bridge_metadata(AvLadderBridge *b,uint32_t season,AvLadderSeasonMetadata *out) {
    (void)b;(void)season;metadata_calls++;*out=(AvLadderSeasonMetadata){1,42,0,0,0,1};return 1;
}
int av_ladder_bridge_request(AvLadderBridge *b,uint32_t ticket,const AvLadderRequest *q) {
    (void)b;(void)ticket;(void)q;requests++;return 1;
}
int av_ladder_bridge_selection(AvLadderBridge *b,uint32_t ticket,uint32_t season,const uint64_t *ids,uint32_t n) {
    (void)b;(void)ticket;(void)season;(void)ids;(void)n;requests++;return 1;
}
/* These paths must never be reached by display/ticket policy tests. */
int av_ladder_bridge_static_isolation(AvLadderBridge *b) {(void)b;abort();}
int av_ladder_bridge_expect_table(AvLadderBridge *b,const uint32_t t[16]) {(void)b;(void)t;abort();}
int av_ladder_bridge_claim_frame(AvLadderBridge *b,uintptr_t p) {(void)b;(void)p;abort();}
int av_ladder_bridge_frame_work(AvLadderBridge *b,AvLadderSeasonMetadata *m) {(void)b;(void)m;abort();}
int av_ladder_bridge_pump(AvLadderBridge *b) {(void)b;abort();}
int av_ladder_bridge_restore_replaced_manager(AvLadderBridge *b) {(void)b;abort();}
int av_ladder_ui_validate(uintptr_t p,int n) {(void)p;(void)n;abort();}
int av_ladder_ui_install(uintptr_t p,int n) {(void)p;(void)n;abort();}
int av_ladder_ui_restore(void) {abort();}
int av_ladder_leagues_needs_refresh(AvLadderLeagues *l,uintptr_t p,void *r,const AvLadderSeasonMetadata *m,uint32_t t) {
    (void)l;(void)p;(void)r;(void)m;(void)t;abort();
}
int av_ladder_leagues_refresh(AvLadderLeagues *l,uintptr_t p,void *r,const AvLadderSeasonMetadata *m,uint32_t t) {
    (void)l;(void)p;(void)r;(void)m;(void)t;abort();
}
int main(void) {
    uint8_t ready=0;uint32_t empty[3]={0};
    hook.owner=(AvLadderBridge *)&ranking_object;hook.ranking=&ranking_object;
    hook.thread=GetCurrentThreadId();hook.code_state=1;
    for(unsigned i=0;i<1000;i++) CHECK(available(&ranking_object,1,0));
    CHECK(population(&ranking_object,1,0,&ready)==42 && ready);
    CHECK(read_calls==1001 && !identity_calls && !metadata_calls && !requests);
    /* A public snapshot is not proof of identity: both personal request paths
     * must still refuse synchronously when Steam identity does not match. */
    CHECK(!page(&ranking_object,1,1,0,1,10));CHECK(!selected(&ranking_object,1,1,0,empty));
    CHECK(identity_calls==2 && read_calls==1001 && !requests && !metadata_calls);
    public_ready=0;ready=1;CHECK(population(&ranking_object,1,0,&ready)==-1 && !ready);
    CHECK(identity_calls==3 && !metadata_calls);
    identity_ok=1;CHECK(available(&ranking_object,1,0));CHECK(metadata_calls==1);
    CHECK(page(&ranking_object,1,1,0,1,10));CHECK(selected(&ranking_object,2,1,0,empty));
    CHECK(requests==2 && identity_calls==6 && metadata_calls==3);
    int reads=read_calls,identities=identity_calls;
    CHECK(!available(&ranking_object,0,0));CHECK(!available(&ranking_object,1,UINT32_MAX));
    CHECK(!available(NULL,1,0));hook.thread++;CHECK(!available(&ranking_object,1,0));
    CHECK(read_calls==reads && identity_calls==identities);
    puts("Public metadata hooks: cached display avoids IPC; refresh and personal tickets enforce identity; wrong scope refused.");return 0;
}
