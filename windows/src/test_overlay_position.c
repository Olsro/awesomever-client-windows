#include <stdio.h>
#include <stdlib.h>
#include "overlay_position.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static unsigned writes;
static int last;
static void *last_self;
static void TC record(void *self,int position){writes++;last=position;last_self=self;}
static void TC other_record(void *self,int position){record(self,position);}
static DWORD WINAPI other_thread(void *self){av_overlay_set_position(self,1);av_overlay_set_position(self,1);return 0;}
/* Emulate the actual native frame and jump to the patched instruction range.
 * Returning through its original epilogue must leave ESI and ESP intact. */
static __attribute__((naked)) void invoke(void *site,void *utils,void *state,unsigned alignment){
    (void)site;(void)utils;(void)state;(void)alignment;
    __asm__ volatile("push %ebp\n\tmov %esp,%ebp\n\tpush %ebx\n\tpush %esi\n\tmov %esp,%ebx\n\tsub 20(%ebp),%esp\n\tpush $1f\n\tpush %ebp\n\tmov %esp,%ebp\n\tpush %esi\n\tmov (%ebp),%eax\n\tmov 8(%eax),%esi\n\tmov 12(%eax),%ecx\n\tmov (%ecx),%edx\n\tmov 16(%eax),%eax\n\tjmp *%esi\n1:\n\tmov %ebx,%esp\n\tpop %esi\n\tpop %ebx\n\tpop %ebp\n\tret");
}
int main(void){
    uintptr_t functions[11]={0};functions[10]=(uintptr_t)record;
    uintptr_t *utils=functions,*other=functions;
    av_overlay_set_position(&utils,2);CHECK(writes==1&&last==2&&last_self==&utils);
    for(unsigned i=0;i<10000;i++)av_overlay_set_position(&utils,2);
    CHECK(writes==1);
    av_overlay_set_position(&utils,1);CHECK(writes==2&&last==1);
    av_overlay_set_position(&other,1);CHECK(writes==3&&last_self==&other);
    functions[10]=(uintptr_t)other_record;av_overlay_set_position(&other,1);CHECK(writes==4);
    av_overlay_position_reset();av_overlay_set_position(&other,1);CHECK(writes==5);
    for(unsigned i=0;i<2;i++){
        callbacks[i].vtable->result(callbacks+i,NULL,1,0);av_overlay_set_position(&other,1);CHECK(writes==5+2*i);
        callbacks[i].vtable->run(callbacks+i,NULL);av_overlay_set_position(&other,1);CHECK(writes==6+2*i);
        callbacks[i].vtable->result(callbacks+i,NULL,0,0);av_overlay_set_position(&other,1);CHECK(writes==7+2*i);
    }
    CHECK(size(callbacks)==1&&size(callbacks+1)==4);
    HANDLE thread=CreateThread(NULL,0,other_thread,&other,0,NULL);CHECK(thread);CHECK(WaitForSingleObject(thread,INFINITE)==WAIT_OBJECT_0);CloseHandle(thread);
    CHECK(writes==11);av_overlay_set_position(&other,1);CHECK(writes==12);
    av_overlay_position_stop();av_overlay_set_position(&other,1);CHECK(writes==13);
    unsigned char *image=VirtualAlloc(NULL,0x482000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    memcpy(image+0x4813cb,expected,sizeof(expected));
    for(unsigned i=0;i<sizeof(expected);i++){
        image[0x4813cb+i]^=1;CHECK(!av_overlay_position_install((uintptr_t)image));image[0x4813cb+i]^=1;
    }
    DWORD old;CHECK(VirtualProtect(image,0x482000,PAGE_EXECUTE_READ,&old));
    unsigned original_state[9]={0};
    for(unsigned alignment=0;alignment<16;alignment+=4){
        original_state[8]=0;invoke(image+0x4813cf,&utils,original_state,alignment);CHECK(last==2);
        original_state[8]=1;invoke(image+0x4813cf,&utils,original_state,alignment);CHECK(last==1);
    }
    CHECK(av_overlay_position_install((uintptr_t)image));CHECK(!av_overlay_position_install((uintptr_t)image));
    CHECK(!memcmp(image+0x4813dd,expected+18,5));
    unsigned state[9]={0};
    for(unsigned alignment=0;alignment<16;alignment+=4){
        state[8]=0;invoke(image+0x4813cf,&utils,state,alignment);CHECK(last==2);
        state[8]=1;invoke(image+0x4813cf,&utils,state,alignment);CHECK(last==1);
        state[8]=0xffffffff;invoke(image+0x4813cf,&utils,state,alignment);CHECK(last==1);
    }
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+0x4813cf,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("Overlay position: duplicate suppression, changed position/interface/setter, lifecycle, connection callbacks, foreign thread, 23 guards, original epilogue and 4 stack alignments passed.");
    return 0;
}
