/* Execute the owned timeout dispatcher and room-listener thunk on synthetic
 * Windows x86 objects. No game process, Steam identity or network is used. */
#include "cloud_match_recovery.h"
#include "ws_recovery.h"
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"check failed at %d\n",__LINE__);exit(1);}}while(0)
static unsigned calls,cases;
static uintptr_t called_self;
static unsigned char *image;
static unsigned char listener[0x20],handler[0x10],manager[0x40],singleton[0x10],cloud[0x30];
static unsigned char frames[8],frame[0xd0],world[0x110],session[0x30],descriptor[0x20],room[0x450];
static unsigned char wrapper[8],socket_object[0x74];
static uintptr_t rooms[9],listeners[1];
static const unsigned char thunk[]={0x8b,0x49,0x18,0xe9,0xf8,0x10,0xec,0xff};
static const unsigned char timer[]={0x53,0x8b,0xd9,0x83,0x7b,0x58,0x01,0x75,0x3a,0xf3,0x0f,0x10,0x43,0x54,0xf3,0x0f,0x10,0x15,0,0,0,0,0x0f,0x2f,0xc2,0x76,0x28,0x0f,0x2f,0xd1,0x72,0x23,0x56,0x57,0x8b,0x7b,0x70,0x33,0xf6,0x2b,0x7b,0x6c,0xc1,0xff,0x02,0x85,0xff,0x74,0x10,0x8b,0x43,0x6c,0x8b,0x0c,0xb0,0x8b,0x01,0xff,0x50,0x0c,0x46,0x3b,0xf7,0x72,0xf0,0x5f,0x5e,0x5b,0xc3};
static void word(void *p,uintptr_t value){uint32_t v=(uint32_t)value;memcpy(p,&v,4);}
static void type(void *p,uintptr_t rva){word(p,(uintptr_t)image+rva);}
static void protect(void *p,size_t n,DWORD flags){DWORD old;CHECK(VirtualProtect(p,n,flags,&old));CHECK(FlushInstructionCache(GetCurrentProcess(),p,n));}
static void reset_objects(void){
    memset(listener,0,sizeof(listener));memset(handler,0,sizeof(handler));memset(manager,0,sizeof(manager));
    memset(singleton,0,sizeof(singleton));memset(cloud,0,sizeof(cloud));memset(frames,0,sizeof(frames));
    memset(frame,0,sizeof(frame));memset(world,0,sizeof(world));memset(session,0,sizeof(session));
    memset(descriptor,0,sizeof(descriptor));memset(room,0,sizeof(room));memset(wrapper,0,sizeof(wrapper));
    memset(socket_object,0,sizeof(socket_object));memset(rooms,0,sizeof(rooms));
    type(listener,0xb626c8);word(listener+0x18,(uintptr_t)handler);word(handler+8,(uintptr_t)manager);
    word(image+0xccf830,(uintptr_t)singleton);word(singleton+8,(uintptr_t)cloud);word(cloud+0x10,(uintptr_t)manager);
    word(manager+0x38,1);rooms[0]=(uintptr_t)wrapper;word(manager,(uintptr_t)rooms);word(manager+4,(uintptr_t)(rooms+1));
    word(wrapper+4,(uintptr_t)room);word(image+0xccf800,(uintptr_t)frames);word(frames,(uintptr_t)frame);
    type(frame,0xbac904);word(frame+0xcc,(uintptr_t)world);type(world,0xbac840);
    world[0x20]=1;word(world+0x10c,2);word(world+0x40,(uintptr_t)session);word(world+0x38,(uintptr_t)descriptor);
    type(session,0xb56430);word(session+8,370);word(session+0x2c,(uintptr_t)room);word(descriptor+0xc,(uintptr_t)room);
    type(room,0xb619a8);word(room+0x68,370);word(room+0x448,3);
    float elapsed=300.125f;memcpy(socket_object+0x54,&elapsed,4);word(socket_object+0x58,1);
    listeners[0]=(uintptr_t)listener;word(socket_object+0x6c,(uintptr_t)listeners);word(socket_object+0x70,(uintptr_t)(listeners+1));
    calls=0;called_self=0;
}
static void tick(unsigned expected){
    float before=299.875f;void *code=image+AV_WS_TIMEOUT_RVA;void *socket=socket_object;
    SetLastError(12345);
    __asm__ volatile("movss %2,%%xmm1;call *%1":"+c"(socket):"r"(code),"m"(before):"eax","edx","xmm0","xmm1","xmm2","memory","cc");
    CHECK(GetLastError()==12345);CHECK(calls==expected);if(expected)CHECK(called_self==(uintptr_t)handler);++cases;
}
int main(void){
    image=VirtualAlloc(NULL,0xcd0000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);CHECK(image);
    memcpy(image+AV_WS_TIMEOUT_RVA,timer,sizeof(timer));word(image+AV_WS_TIMEOUT_RVA+AV_WS_TIMEOUT_OPERAND_OFFSET,(uintptr_t)(image+AV_WS_ORIGINAL_THRESHOLD_RVA));
    float thirty=30;memcpy(image+AV_WS_ORIGINAL_THRESHOLD_RVA,&thirty,4);
    memcpy(image+0x31d650,thunk,sizeof(thunk));
    /* Original helper substitute only records the receiver and call count. */
    unsigned char fatal[]={0x89,0x0d,0,0,0,0,0xff,0x05,0,0,0,0,0xc3};
    word(fatal+2,(uintptr_t)&called_self);word(fatal+8,(uintptr_t)&calls);memcpy(image+0x1de750,fatal,sizeof(fatal));
    word(image+0xb626c8+0xc,(uintptr_t)(image+0x31d650));
    protect(image+AV_WS_TIMEOUT_RVA,sizeof(timer),PAGE_EXECUTE_READ);
    protect(image+0x31d650,sizeof(thunk),PAGE_EXECUTE_READ);protect(image+0x1de750,sizeof(fatal),PAGE_EXECUTE_READ);
    CHECK(av_ws_recovery_install((uintptr_t)image));
    reset_objects();tick(1); /* Reproduces fatal callback at the existing 300s bound. */
    CHECK(av_cloud_match_recovery_install((uintptr_t)image));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+0x31d650,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    reset_objects();tick(0);
    /* Direct/non-timeout notification must still reach the original helper. */
    ((void (__attribute__((thiscall)) *)(void *))(image+0x31d650))(listener);CHECK(calls==1);CHECK(called_self==(uintptr_t)handler);++cases;
    reset_objects();word(image+0xccf800,0);tick(1); /* Menu. */
    reset_objects();type(frame,0xba0ce8);tick(1); /* Selection/menu frame. */
    reset_objects();word(frame+0xcc,0);tick(1);
    reset_objects();world[0x20]=0;tick(1); /* Not started. */
    reset_objects();world[0x17]=1;tick(1); /* Result. */
    reset_objects();word(world+0x10c,1);tick(1); /* Loading. */
    reset_objects();word(world+0x1c,1);tick(1); /* Replay. */
    reset_objects();word(world+0x40,0);tick(1);
    reset_objects();type(session,0xb56400);tick(1); /* Non-online helper. */
    reset_objects();word(world+0x38,0);tick(1);
    reset_objects();word(session+0x2c,0);tick(1);
    for(unsigned state=0;state<=4;state++){if(state==3)continue;reset_objects();word(room+0x448,state);tick(1);}
    reset_objects();word(session+8,371);tick(1); /* Different source identity. */
    reset_objects();word(session+8,0);word(room+0x68,0);tick(1);
    reset_objects();word(session+12,0x80000000);word(room+0x6c,0x80000000);tick(1);
    reset_objects();word(wrapper+4,0);tick(1); /* World not retained in this manager. */
    reset_objects();word(manager+4,(uintptr_t)(rooms+9));tick(1); /* Bounded vector. */
    reset_objects();word(manager+4,(uintptr_t)rooms-4);tick(1);
    reset_objects();word(manager+4,(uintptr_t)rooms+1);tick(1);
    reset_objects();word(handler+8,(uintptr_t)room);tick(1); /* Different room manager. */
    reset_objects();word(manager+0x38,0);tick(1);
    reset_objects();word(singleton+8,0);tick(1);
    reset_objects();word(image+0xccf830,0);tick(1);
    reset_objects();word(world+0x38,1);tick(1); /* Unreadable descriptor. */
    reset_objects();type(room,0);tick(1);
    reset_objects();type(world,0);tick(1);
    CHECK(!av_cloud_match_recovery_install((uintptr_t)image));
    for(unsigned i=0;i<sizeof(thunk);i++){
        protect(image+0x31d650,sizeof(thunk),PAGE_EXECUTE_READWRITE);memcpy(image+0x31d650,thunk,sizeof(thunk));image[0x31d650+i]^=1;
        CHECK(!av_cloud_match_recovery_install((uintptr_t)image));
    }
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    printf("{\"cases\":%u,\"originalTimeoutReproduced\":true,\"runningMatchPreserved\":true,\"otherContextsAndCallersPreserved\":true,\"unknownLayoutsUseOriginalCallback\":true,\"lastErrorPreserved\":true,\"thunkGuardPassed\":true,\"codeProtectionRestored\":true}\n",cases);
    return 0;
}
