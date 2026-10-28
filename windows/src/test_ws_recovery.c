/* Execute the pinned native timeout routine against synthetic listener objects.
 * No game, credential, network or Steam access is involved. */
#include "ws_recovery.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"check failed at %d\n",__LINE__); exit(1); } } while(0)
static const unsigned char original_function[]={0x53,0x8b,0xd9,0x83,0x7b,0x58,0x01,0x75,0x3a,0xf3,0x0f,0x10,0x43,0x54,0xf3,0x0f,0x10,0x15,0x2c,0x2f,0xfb,0x00,0x0f,0x2f,0xc2,0x76,0x28,0x0f,0x2f,0xd1,0x72,0x23,0x56,0x57,0x8b,0x7b,0x70,0x33,0xf6,0x2b,0x7b,0x6c,0xc1,0xff,0x02,0x85,0xff,0x74,0x10,0x8b,0x43,0x6c,0x8b,0x0c,0xb0,0x8b,0x01,0xff,0x50,0x0c,0x46,0x3b,0xf7,0x72,0xf0,0x5f,0x5e,0x5b,0xc3};
static unsigned calls;
static void __attribute__((fastcall)) notified(void *self,void *unused) {
    (void)self;(void)unused;++calls;
}
static void run(void *code,void *socket,float before) {
    __asm__ volatile("movss %2,%%xmm1; call *%1"
        : "+c"(socket) : "r"(code), "m"(before)
        : "eax","edx","xmm0","xmm1","xmm2","memory","cc");
}
static void writable(unsigned char *image) {
    DWORD old;CHECK(VirtualProtect(image+AV_WS_TIMEOUT_RVA,0x45,PAGE_EXECUTE_READWRITE,&old));
}
static void reset(unsigned char *image) {
    uint32_t address=(uint32_t)(uintptr_t)(image+AV_WS_ORIGINAL_THRESHOLD_RVA);DWORD old;
    writable(image);
    memcpy(image+AV_WS_TIMEOUT_RVA,original_function,sizeof(original_function));
    memcpy(image+AV_WS_TIMEOUT_RVA+AV_WS_TIMEOUT_OPERAND_OFFSET,&address,4);
    CHECK(FlushInstructionCache(GetCurrentProcess(),image+AV_WS_TIMEOUT_RVA,sizeof(original_function)));
    CHECK(VirtualProtect(image+AV_WS_TIMEOUT_RVA,0x45,PAGE_EXECUTE_READ,&old));
}
int main(void) {
    unsigned char *image=VirtualAlloc(NULL,0xbc0000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    unsigned char socket[0x74]={0},expected[sizeof(original_function)];
    void *vtable[4]={0,0,0,(void *)notified};
    void ***begin,***end;uint32_t state=1;float now=30.125f,thirty=30.0f;
    MEMORY_BASIC_INFORMATION protection;
    CHECK(image!=NULL);
    memcpy(image+AV_WS_ORIGINAL_THRESHOLD_RVA,&thirty,4);reset(image);
    memcpy(expected,image+AV_WS_TIMEOUT_RVA,sizeof(expected));
    memcpy(socket+0x58,&state,4);memcpy(socket+0x54,&now,4);
    /* Native listeners are pointers to objects whose first word is a vtable. */
    void *objects[2]={vtable,vtable};void *object_ptrs[2]={&objects[0],&objects[1]};
    begin=(void ***)object_ptrs;end=begin+2;
    memcpy(socket+0x6c,&begin,4);memcpy(socket+0x70,&end,4);
    run(image+AV_WS_TIMEOUT_RVA,socket,29.875f);CHECK(calls==2);
    calls=0;CHECK(av_ws_recovery_install((uintptr_t)image));
    CHECK(VirtualQuery(image+AV_WS_TIMEOUT_RVA,&protection,sizeof(protection)));
    CHECK(protection.Protect==PAGE_EXECUTE_READ);
    CHECK(!memcmp(image+AV_WS_ORIGINAL_THRESHOLD_RVA,&thirty,4));
    for(unsigned i=0;i<sizeof(expected);++i)
        if(i<AV_WS_TIMEOUT_OPERAND_OFFSET || i>=AV_WS_TIMEOUT_OPERAND_OFFSET+4)
            CHECK(expected[i]==image[AV_WS_TIMEOUT_RVA+i]);
    run(image+AV_WS_TIMEOUT_RVA,socket,29.875f);CHECK(calls==0);
    now=300.0f;memcpy(socket+0x54,&now,4);
    run(image+AV_WS_TIMEOUT_RVA,socket,299.875f);CHECK(calls==0);
    now=300.125f;memcpy(socket+0x54,&now,4);
    run(image+AV_WS_TIMEOUT_RVA,socket,300.0f);CHECK(calls==2);
    run(image+AV_WS_TIMEOUT_RVA,socket,300.0625f);CHECK(calls==2);
    state=2;memcpy(socket+0x58,&state,4);
    run(image+AV_WS_TIMEOUT_RVA,socket,299.875f);CHECK(calls==2);
    state=1;now=0;memcpy(socket+0x58,&state,4);memcpy(socket+0x54,&now,4);
    run(image+AV_WS_TIMEOUT_RVA,socket,300.125f);CHECK(calls==2);
    CHECK(!av_ws_recovery_install((uintptr_t)image));
    /* Every instruction byte, the relocated operand and constant are guarded. */
    for(unsigned i=0;i<sizeof(expected);++i) {
        reset(image);writable(image);image[AV_WS_TIMEOUT_RVA+i]^=1;
        CHECK(!av_ws_recovery_install((uintptr_t)image));
    }
    reset(image);image[AV_WS_ORIGINAL_THRESHOLD_RVA]^=1;
    CHECK(!av_ws_recovery_install((uintptr_t)image));
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("{\"original30SecondCallbackReproduced\":true,\"patched30SecondCallbackDeferred\":true,\"bounded300SecondCallbackPreserved\":true,\"otherStatesAndResetPreserved\":true,\"onlyOperandChanged\":true,\"sharedConstantUnchanged\":true,\"instructionAndConstantGuardsPassed\":true,\"codeProtectionRestored\":true}");
    return 0;
}
