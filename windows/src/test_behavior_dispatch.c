#include <stdio.h>
#include <stdlib.h>
#include "behavior_dispatch.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static uint32_t seen[8] __attribute__((used)),seen_flags __attribute__((used));
static uint32_t before_sp __attribute__((used)),after_sp __attribute__((used)),before_flags __attribute__((used));
static uintptr_t invoke_site __attribute__((used));
static uint32_t factory[3] __attribute__((used))={0,0,1};
static __attribute__((naked)) void capture(void) {
    __asm__ volatile("mov %eax,_seen\n\tmov %ecx,_seen+4\n\tmov %edx,_seen+8\n\tmov %ebx,_seen+12\n\tmov %ebp,_seen+16\n\tmov %esi,_seen+20\n\tmov %edi,_seen+24\n\tmov %esp,_seen+28\n\tpushfl\n\tpop _seen_flags\n\tret");
}
static __attribute__((naked)) void probe(const char *name) {
    (void)name;
    __asm__ volatile("pushal\n\tmov 36(%esp),%ecx\n\tmov $0x12345678,%eax\n\tmov $0x23456789,%edx\n\tmov $0x3456789a,%ebx\n\tmov $0x456789ab,%ebp\n\tmov $0x56789abc,%esi\n\tmov $_factory,%edi\n\tmov %esp,_before_sp\n\tpushfl\n\tpop _before_flags\n\tcall *_invoke_site\n\tmov %esp,_after_sp\n\tpopal\n\tret");
}
static void redirect(uintptr_t address,uintptr_t target) {
    DWORD old,restored;unsigned char jump[5]={0xe9};uint32_t rel=(uint32_t)(target-address-5);memcpy(jump+1,&rel,4);
    CHECK(VirtualProtect((void *)address,5,PAGE_EXECUTE_READWRITE,&old));memcpy((void *)address,jump,5);
    CHECK(FlushInstructionCache(GetCurrentProcess(),(void *)address,5));CHECK(VirtualProtect((void *)address,5,old,&restored));
}
int main(void) {
    unsigned char *image=VirtualAlloc(NULL,0xc00000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);CHECK(image);
    CHECK(!av_behavior_dispatch_install((uintptr_t)image));
    memcpy(image+0x68500f,factory_guard,sizeof(factory_guard));
    for(size_t i=0;i<BRANCH_COUNT;i++){expected(branches+i,(uintptr_t)image,image+branches[i].site);strcpy((char *)image+branches[i].name,branches[i].text);}
    /* Every guarded instruction byte and every name must reject before writes. */
    for(size_t i=0;i<BRANCH_COUNT;i++) {
        for(unsigned j=0;j<12;j++){image[branches[i].site+j]^=1;CHECK(!av_behavior_dispatch_install((uintptr_t)image));image[branches[i].site+j]^=1;}
        image[branches[i].name]^=1;CHECK(!av_behavior_dispatch_install((uintptr_t)image));image[branches[i].name]^=1;
    }
    for(unsigned j=0;j<sizeof(factory_guard);j++){image[0x68500f+j]^=1;CHECK(!av_behavior_dispatch_install((uintptr_t)image));image[0x68500f+j]^=1;}
    DWORD old;CHECK(VirtualProtect(image,0xc00000,PAGE_EXECUTE_READ,&old));
    CHECK(av_behavior_dispatch_install((uintptr_t)image));CHECK(!av_behavior_dispatch_install((uintptr_t)image));
    for(size_t i=0;i<BRANCH_COUNT;i++) {
        uintptr_t want=branches[i].site==FIRST_SITE?(uintptr_t)original:(uintptr_t)image+branches[i].site;
        CHECK(route(branches[i].text,factory)==want);
        factory[2]=0;CHECK(route(branches[i].text,factory)==(branches[i].site>=GATED_SITE?(uintptr_t)original:want));factory[2]=1;
        char name[128];strcpy(name,branches[i].text);
        for(unsigned j=0;name[j];j++)name[j]=(char)fold((unsigned char)name[j]);
        CHECK(route(name,factory)==want);
        for(unsigned j=0;name[j];j++)if((j&1)&&name[j]>='A'&&name[j]<='Z')name[j]+=32;
        CHECK(route(name,factory)==want);
        strcat(name,"!");CHECK(route(name,factory)==(uintptr_t)original);
    }
    char long_name[130];memset(long_name,'a',sizeof(long_name));long_name[129]=0;
    CHECK(route("",factory)== (uintptr_t)original);CHECK(route(long_name,factory)==(uintptr_t)original);CHECK(route("\xffunknown",factory)== (uintptr_t)original);
    const Branch *chosen=branches;while(chosen->site==FIRST_SITE)chosen++;
    redirect((uintptr_t)image+chosen->site,(uintptr_t)capture);invoke_site=(uintptr_t)image+FIRST_SITE;
    probe(chosen->text);
    CHECK(seen[0]==0x12345678&&seen[1]==(uintptr_t)chosen->text&&seen[2]==0x23456789&&seen[3]==0x3456789a);
    CHECK(seen[4]==0x456789ab&&seen[5]==0x56789abc&&seen[6]==(uintptr_t)factory&&seen[7]==before_sp-4);
    CHECK(before_sp==after_sp&&before_flags==seen_flags);
    /* Fallback performs exactly the displaced mov edx,<first-name>. */
    first_call=(uintptr_t)capture;probe("unknown");
    CHECK(seen[0]==0x12345678&&seen[2]==first_name&&seen[3]==0x3456789a);
    CHECK(seen[4]==0x456789ab&&seen[5]==0x56789abc&&seen[6]==(uintptr_t)factory);
    CHECK(before_sp==after_sp&&before_flags==seen_flags);
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+FIRST_SITE,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("Behavior dispatch: all 109 branches, ASCII case folding, unknown fallback, every byte/name guard, registers/flags/stack and RX protection passed.");return 0;
}
