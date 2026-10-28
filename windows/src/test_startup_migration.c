#include <stdio.h>
#include <stdlib.h>
#include "startup_migration.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static unsigned calls;
static unsigned char result;
static void *observed;
static unsigned char __attribute__((thiscall)) original(void *self){calls++;observed=self;return result;}
static unsigned char __attribute__((naked)) invoke(void *fn,void *self,unsigned alignment){
    (void)fn;(void)self;(void)alignment;
    __asm__ volatile("push %ebp\n\tmov %esp,%ebp\n\tsub 16(%ebp),%esp\n\tmov 12(%ebp),%ecx\n\tcall *8(%ebp)\n\tmov %ebp,%esp\n\tpop %ebp\n\tret");
}
int main(void){
    unsigned char *image=VirtualAlloc(NULL,0xcd0000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    memcpy(image+0x315eca,expected,sizeof(expected));
    for(unsigned i=0;i<sizeof(expected);i++){image[0x315eca+i]^=1;CHECK(!av_startup_migration_install((uintptr_t)image));image[0x315eca+i]^=1;}
    DWORD old;CHECK(VirtualProtect(image+0x315000,4096,PAGE_EXECUTE_READ,&old));
    CHECK(av_startup_migration_install((uintptr_t)image));CHECK(!av_startup_migration_install((uintptr_t)image));
    int32_t displacement;memcpy(&displacement,image+0x315ecb,4);void *hook=image+0x315ecf+displacement;
    CHECK(frame_slot==(uintptr_t)image+0xccf800&&predicate==(uintptr_t)image+0x315d60);
    predicate=(uintptr_t)original;
    for(unsigned alignment=0;alignment<16;alignment+=4){
        *(uintptr_t *)frame_slot=0;CHECK(invoke(hook,image,alignment)==0&&calls==3*alignment/4);
        *(uintptr_t *)frame_slot=1;result=1;CHECK(invoke(hook,image,alignment)==1&&observed==image);
        result=0;CHECK(invoke(hook,image+4,alignment)==0&&observed==image+4);
        result=1;CHECK(invoke(hook,image,alignment)==1);
        *(uintptr_t *)frame_slot=0;CHECK(invoke(hook,image,alignment)==0);
    }
    CHECK(calls==12&&av_startup_migration_status[1]==8);CHECK(!memcmp(image+0x315ecf,expected+5,8));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+0x315eca,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("Startup migration: no predicate before singleton publication; original true/false/self and repeat teardown preserved, 13 guards and 4 stack alignments passed.");return 0;
}
