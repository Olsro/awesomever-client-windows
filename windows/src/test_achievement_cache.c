#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "achievement_cache.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static unsigned reads;
static unsigned char success=1,value=1;
static uint32_t stamp=123;
static unsigned char __attribute__((fastcall)) get(void *self,void *unused,const char *name,unsigned char *out) {
    (void)self;(void)unused;CHECK(name!=NULL);reads++;*out=value;return success;
}
static unsigned char __attribute__((fastcall)) get_time(void *self,void *unused,const char *name,unsigned char *out,uint32_t *time) {
    unsigned char r=get(self,unused,name,out);*time=stamp;return r;
}
static void *target(unsigned char *call){int32_t rel;memcpy(&rel,call+1,4);return call+5+rel;}
static unsigned char __attribute__((naked)) invoke_unlock(void *fn,void *stats,const char *name,unsigned char *out,uint32_t *time) {
    (void)fn;(void)stats;(void)name;(void)out;(void)time;
    __asm__ volatile("push %ebx\n\tmov 12(%esp),%ebx\n\tpush 24(%esp)\n\tpush 24(%esp)\n\tpush 24(%esp)\n\tcall *20(%esp)\n\tpop %ebx\n\tret");
}
int main(void) {
    uintptr_t vtable[10]={0};vtable[6]=(uintptr_t)get;vtable[9]=(uintptr_t)get_time;
    uintptr_t *stats=vtable,*other=vtable;unsigned char out=0;uint32_t time=0;
    CHECK(achievement(&stats,"known",&out)==1&&out==1&&reads==1);
    value=0;out=0;CHECK(achievement(&stats,"known",&out)==1&&out==1&&reads==1);
    unsigned char event[152]={0};uint64_t game=204300,user=42;memcpy(event,&game,8);memcpy(event+16,&user,8);
    av_achievement_cache_user(user);CHECK(achievement(&stats,"known",&out)==1&&out==0&&reads==2);
    success=0;value=0;CHECK(achievement(&stats,"missing",&out)==0&&reads==3);
    CHECK(achievement(&stats,"missing",&out)==0&&reads==3);
    CHECK(achievement(&other,"missing",&out)==0&&reads==4);
    success=1;CHECK(av_achievement_unlock(&stats,"known",&out,&time)==1&&time==123&&reads==5);
    stamp=456;time=0;CHECK(av_achievement_unlock(&stats,"known",&out,&time)==1&&time==123&&reads==5);
    av_achievement_cache_reset();CHECK(av_achievement_unlock(&stats,"known",&out,&time)==1&&time==456&&reads==6);
    CHECK(achievement(&stats,"events",&out)==1&&reads==7);
    uint64_t foreign=43;memcpy(event+16,&foreign,8);callback_run(callbacks,event);
    CHECK(achievement(&stats,"events",&out)==1&&reads==7);
    memcpy(event+16,&user,8);callback_result(callbacks,event,1,0);
    CHECK(achievement(&stats,"events",&out)==1&&reads==7);
    callback_run(callbacks,event);CHECK(achievement(&stats,"events",&out)==1&&reads==8);
    memset(event,0,sizeof(event));memcpy(event,&game,8);strcpy((char *)event+9,"another");callback_run(callbacks+1,event);
    CHECK(achievement(&stats,"events",&out)==1&&reads==8);
    strcpy((char *)event+9,"events");callback_run(callbacks+1,event);
    CHECK(achievement(&stats,"events",&out)==1&&reads==9);
    memcpy(event,&foreign,8);callback_run(callbacks+2,event);CHECK(achievement(&stats,"events",&out)==1&&reads==9);
    memcpy(event,&user,8);callback_run(callbacks+2,event);CHECK(achievement(&stats,"events",&out)==1&&reads==10);
    CHECK(callback_size(callbacks)==24&&callback_size(callbacks+1)==152&&callback_size(callbacks+2)==8);
    reads=8;
    unsigned char *image=VirtualAlloc(NULL,0x100000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    const unsigned char direct[]={0x8b,0x40,0x18,0xff,0xd0},indirect[]={0x8b,0xcb,0xff,0x50,0x24};
    memcpy(image+0xf656f,direct,5);memcpy(image+0xf65b7,direct,5);memcpy(image+0xf6a53,indirect,5);
    const unsigned offsets[]={0xf656f,0xf65b7,0xf6a53};
    for(unsigned s=0;s<3;s++)for(unsigned i=0;i<5;i++){image[offsets[s]+i]^=1;CHECK(!av_achievement_cache_install((uintptr_t)image));image[offsets[s]+i]^=1;}
    DWORD old;CHECK(VirtualProtect(image,0x100000,PAGE_EXECUTE_READ,&old));
    CHECK(av_achievement_cache_install((uintptr_t)image));CHECK(!av_achievement_cache_install((uintptr_t)image));
    typedef unsigned char (__attribute__((thiscall)) *Get)(void *,const char *,unsigned char *);
    Get hooked=(Get)target(image+0xf656f);CHECK(hooked(&stats,"abi",&out)==1&&reads==9);
    hooked=(Get)target(image+0xf65b7);CHECK(hooked(&stats,"abi",&out)==1&&reads==9);
    CHECK(invoke_unlock(target(image+0xf6a53),&stats,"abi",&out,&time)==1&&time==456&&reads==10);
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+0xf6a53,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(VirtualFree(image,0,MEM_RELEASE));puts("Achievement cache: values, failures, account isolation, stats/achievement/unload events, SDK reset, byte guards and x86 ABI passed.");return 0;
}
