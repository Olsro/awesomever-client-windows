#include <stdio.h>
#include <stdlib.h>
#include "ladder_leagues.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
int main(void) {
    unsigned char *image=VirtualAlloc(NULL,0xcd0000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    unsigned char platform[0x64]={0},ranking[0x24]={0},model[0x2c]={0},rows[9*28]={0};CHECK(image);
    uintptr_t base=(uintptr_t)image;AvLadderLeagues state={0},before;
    AvLadderSeasonMetadata m={1,0,0,100,100,1};
    set_word(base+0xccf830,(uint32_t)(uintptr_t)platform);set_word((uintptr_t)platform,(uint32_t)(base+0xb79474));
    set_word((uintptr_t)platform+0x48,(uint32_t)(uintptr_t)ranking);set_word((uintptr_t)platform+0x60,(uint32_t)(uintptr_t)model);
    set_word((uintptr_t)ranking+0x20,1);set_word((uintptr_t)model,(uint32_t)(uintptr_t)ranking);set_word((uintptr_t)model+8,1);
    before=state;CHECK(av_ladder_leagues_needs_refresh(&state,base,ranking,&m,100));CHECK(!memcmp(&state,&before,sizeof(state)));
    CHECK(av_ladder_leagues_refresh(&state,base,ranking,&m,100)==1);CHECK(!av_ladder_leagues_needs_refresh(&state,base,ranking,&m,10000));
    m.population=100;before=state;CHECK(av_ladder_leagues_needs_refresh(&state,base,ranking,&m,10000));CHECK(!memcmp(&state,&before,sizeof(state)));
    state.population=100;set_word((uintptr_t)model+0x14,(uint32_t)(uintptr_t)rows);set_word((uintptr_t)model+0x18,(uint32_t)(uintptr_t)(rows+sizeof(rows)));set_word((uintptr_t)model+0x1c,(uint32_t)(uintptr_t)(rows+sizeof(rows)));
    for(unsigned i=0;i<9;i++)rows[i*28+0x10]=1;
    CHECK(!av_ladder_leagues_needs_refresh(&state,base,ranking,&m,60099));CHECK(av_ladder_leagues_needs_refresh(&state,base,ranking,&m,60100));
    rows[0x10]=0;CHECK(!av_ladder_leagues_needs_refresh(&state,base,ranking,&m,60100));rows[0x10]=1;
    state.model=0;CHECK(av_ladder_leagues_needs_refresh(&state,base,ranking,&m,100));state.model=(uintptr_t)model;
    set_word((uintptr_t)model+8,0);CHECK(av_ladder_leagues_needs_refresh(&state,base,ranking,&m,100));set_word((uintptr_t)model+8,1);
    m.valid=0;CHECK(av_ladder_leagues_needs_refresh(&state,base,ranking,&m,100));
    CHECK(VirtualFree(image,0,MEM_RELEASE));puts("League idle probe: no writes, model replacement, season/population change, readiness and exact refresh boundary passed.");return 0;
}
