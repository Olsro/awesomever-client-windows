/* Windows x86 fixture: native queue layout and ABI, never real credentials. */
#include "replay_recovery.h"
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"check failed at %d\n",__LINE__);exit(1);}}while(0)
#define CALL_RVA 0x7121abu
static unsigned char *image;
static unsigned char uploader[0x70],frames[4],frame[0xd0],world[0x110],recorder[0x64],session[0x30],descriptor[0x10];
static unsigned char room[0x450],registry[0x20],member[0x580],root[0xe4],network[0x20],singleton[0x10],cloud[0x28],transport[0xc4],ws[0x5c];
static unsigned char jobs[3][0x60],data[3][2][8];
static uint32_t local[1],jobptrs[3];
static unsigned setters,cases;
static uint32_t observed_self __attribute__((used)),observed_flags __attribute__((used));
static float observed_dt __attribute__((used)),observed_xmm7 __attribute__((used));
static void word(void *p,uintptr_t v){uint32_t x=(uint32_t)v;memcpy(p,&x,4);}
static unsigned get(const void *p){unsigned x;memcpy(&x,p,4);return x;}
static void scalar(void *p,float v){memcpy(p,&v,4);}
static void type(void *p,unsigned rva){word(p,(uintptr_t)image+rva);}
static void protect(void *p,size_t n,DWORD flags){DWORD old;CHECK(VirtualProtect(p,n,flags,&old));CHECK(FlushInstructionCache(GetCurrentProcess(),p,n));}
static void __attribute__((thiscall)) setter(void *self,int value){CHECK(self==session);CHECK(value==1);member[0x55e]=(unsigned char)value;++setters;}
static void __attribute__((naked)) record_update(void){
    __asm__ volatile("movl %ecx,_observed_self;pushfl;popl _observed_flags;movss %xmm1,_observed_dt;movss %xmm7,_observed_xmm7;addl $4,%esp;popl %ebp;ret");
}
static void jump(unsigned char *at,void *to){at[0]=0xe9;word(at+1,(uintptr_t)to-(uintptr_t)(at+5));}
static uint64_t epoch=100000;
static void reset(void){
    /* A new room ID prevents state leaking between fixture scenarios. */
    memset(uploader,0,sizeof(uploader));memset(world,0,sizeof(world));memset(member,0,sizeof(member));
    memset(jobs,0,sizeof(jobs));memset(data,0x6b,sizeof(data));memset(network,0,sizeof(network));
    type(uploader,0xb4e054);word(uploader+8,(uintptr_t)world);uploader[0x24]=uploader[0x54]=1;
    word(image+0xccf800,(uintptr_t)frames);word(frames,(uintptr_t)frame);type(frame,0xbac904);word(frame+0xcc,(uintptr_t)world);
    type(world,0xbac840);world[0x20]=1;word(world+0x10c,2);word(world+0xd4,(uintptr_t)recorder);word(recorder+0x60,(uintptr_t)uploader);
    word(world+0x40,(uintptr_t)session);type(session,0xb56430);word(world+0x38,(uintptr_t)descriptor);word(descriptor+0xc,(uintptr_t)room);
    type(room,0xb619a8);word(room+0x448,3);word(session+0x2c,(uintptr_t)room);epoch+=100000;
    memcpy(session+8,&epoch,8);memcpy(room+0x68,&epoch,8);
    word(room+0x88,(uintptr_t)registry);word(registry+0x18,(uintptr_t)local);word(registry+0x1c,(uintptr_t)(local+1));local[0]=(uint32_t)(uintptr_t)member;
    type(member,0xb53ad0);type(member+0x558,0xb4056c);member[0x56c]=1;member[0x55d]=member[0x55e]=1;
    word(image+0xccf4a8,(uintptr_t)root);type(root,0xb55ea4);word(root+0xe0,(uintptr_t)network);type(network,0xb50774);network[0x14]=1;
    word(image+0xccf830,(uintptr_t)singleton);word(singleton+8,(uintptr_t)cloud);word(cloud+0x24,(uintptr_t)transport);word(transport+0xc0,(uintptr_t)ws);word(ws+0x58,0);
    word(uploader+0x3c,(uintptr_t)jobptrs);word(uploader+0x40,(uintptr_t)(jobptrs+3));
    for(unsigned i=0;i<3;i++){
        jobptrs[i]=(uint32_t)(uintptr_t)jobs[i];scalar(jobs[i],i*10.0f);scalar(jobs[i]+4,(i+1)*10.0f);
        scalar(jobs[i]+0x14,4.0f);word(jobs[i]+0x38,4);word(jobs[i]+0x5c,4);
        word(jobs[i]+0x30,(uintptr_t)data[i][0]);word(jobs[i]+0x34,8);word(jobs[i]+0x54,(uintptr_t)data[i][1]);word(jobs[i]+0x58,8);
    }
    setters=0;av_replay_recovery_test_tick((uintptr_t)uploader,epoch);
}
static void tick(unsigned delta){av_replay_recovery_test_tick((uintptr_t)uploader,epoch+delta);}
static void fail(unsigned job){word(jobs[job]+0xc,3);word(jobs[job]+0x38,5);scalar(jobs[job]+0x14,32.0f);scalar(jobs[job]+0x10,33.0f);}
static void disconnect(void){network[0x14]=0;word(ws+0x58,1);tick(250);}
static void reconnect(void){network[0x14]=1;word(ws+0x58,0);tick(1000);}
static void recovered(unsigned job){CHECK(get(jobs[job]+0xc)==0);CHECK(get(jobs[job]+0x38)==5);CHECK(get(jobs[job]+0x5c)==4);CHECK(get(jobs[job]+0x10)==0);float d;memcpy(&d,jobs[job]+0x14,4);CHECK(d==4.0f);for(unsigned i=0;i<sizeof(data);i++)CHECK(((unsigned char *)data)[i]==0x6b);++cases;}
int main(void){
    image=VirtualAlloc(NULL,0xcd0000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);CHECK(image);
    unsigned char owner[]={0x8b,0x8f,0xd4,0,0,0,0x8b,0x49,0x60};memcpy(image+CALL_RVA-9,owner,sizeof(owner));
    image[CALL_RVA]=0xe8;word(image+CALL_RVA+1,0x1b4160u-CALL_RVA-5);image[CALL_RVA+5]=0xc3;
    unsigned char prologue[]={0x55,0x8b,0xec,0x6a,0xff};memcpy(image+0x1b4160,prologue,5);jump(image+0x1b4165,record_update);jump(image+0x243700,setter);
    protect(image+CALL_RVA-9,15,PAGE_EXECUTE_READ);protect(image+0x1b4160,10,PAGE_EXECUTE_READ);protect(image+0x243700,5,PAGE_EXECUTE_READ);
    CHECK(av_replay_recovery_install((uintptr_t)image));
    reset();fail(0);tick(10000);CHECK(get(jobs[0]+0xc)==3&&setters==0);++cases; // Ordinary failure unchanged.
    reset();fail(0);disconnect();fail(1);tick(500);CHECK(get(jobs[1]+0xc)==3&&setters==0);++cases;
    member[0x55d]=member[0x55e]=2;reconnect();tick(3999);CHECK(get(jobs[1]+0xc)==3);tick(4250);recovered(1);CHECK(setters==1&&member[0x55e]==1);CHECK(get(jobs[0]+0xc)==3);++cases;
    fail(1);tick(4500);CHECK(get(jobs[1]+0xc)==3&&setters==1);++cases; // Only once per outage.
    fail(2);tick(31500);CHECK(get(jobs[2]+0xc)==3&&setters==1);++cases; // Recovery window bounded.
    reset();disconnect();fail(1);reconnect();word(jobs[2]+0x30,1);tick(4500);CHECK(get(jobs[1]+0xc)==3&&setters==0);++cases; // Whole queue validates first.
    reset();disconnect();fail(1);reconnect();word(uploader+0x40,(uintptr_t)jobptrs+1025*4);tick(4500);CHECK(get(jobs[1]+0xc)==3&&setters==0);++cases;
    reset();disconnect();fail(1);reconnect();word(jobs[2]+0x34,1048577);tick(4500);CHECK(get(jobs[1]+0xc)==3&&setters==0);++cases;
    for(unsigned scenario=0;scenario<12;scenario++){
        reset();disconnect();fail(1);reconnect();
        switch(scenario){
            case 0:uploader[0x24]=0;break;case 1:uploader[0x54]=0;break;
            case 2:world[0x17]=1;break;case 3:word(world+0x1c,1);break;
            case 4:word(uploader+8,1);break;case 5:word(recorder+0x60,0);break;
            case 6:member[0x56c]=0;break;case 7:member[0x55d]=3;break;
            case 8:word(room+0x448,4);break;case 9:type(session,0);break;
            case 10:word(ws+0x58,1);break;case 11:network[0x14]=0;break;
        }
        tick(4500);CHECK(get(jobs[1]+0xc)==3&&setters==0);++cases;
    }
    reset();disconnect();fail(1);reconnect();tick(4500);recovered(1);
    reset();word(uploader+0x3c,0);word(uploader+0x40,0);disconnect();
    word(uploader+0x3c,(uintptr_t)jobptrs);word(uploader+0x40,(uintptr_t)(jobptrs+3));fail(1);reconnect();tick(4500);recovered(1);
    /* Real patched call preserves the game's unusual XMM1 dt argument. */
    reset();float dt=0.125f,sentinel=37.25f;void *self=uploader,*call=image+CALL_RVA;
    SetLastError(12345);
    __asm__ volatile("movss %2,%%xmm1;movss %3,%%xmm7;stc;call *%1":"+c"(self):"r"(call),"m"(dt),"m"(sentinel):"eax","edx","xmm0","xmm1","xmm2","xmm7","cc","memory");
    CHECK(observed_self==(uint32_t)(uintptr_t)uploader&&observed_dt==dt&&observed_xmm7==sentinel&&(observed_flags&1));CHECK(GetLastError()==12345);++cases;
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+CALL_RVA,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(!av_replay_recovery_install((uintptr_t)image));
    for(unsigned i=0;i<14;i++){
        protect(image+CALL_RVA-9,15,PAGE_EXECUTE_READWRITE);
        memcpy(image+CALL_RVA-9,owner,9);image[CALL_RVA]=0xe8;word(image+CALL_RVA+1,0x1b4160u-CALL_RVA-5);
        image[CALL_RVA-9+i]^=1;
        CHECK(!av_replay_recovery_install((uintptr_t)image));
    }
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    printf("{\"cases\":%u,\"retriesOnlyAfterReconnect\":true,\"originalPayloadsAndFailedStatesPreserved\":true,\"preexistingFailuresExcluded\":true,\"oneRetryBudgetPerOutage\":true,\"unknownContextsUntouched\":true,\"nativeCallAbiPreserved\":true,\"lastErrorPreserved\":true,\"codeProtectionRestored\":true}\n",cases);
    return 0;
}
