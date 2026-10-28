#include <stdio.h>
#include <stdlib.h>
#include "live_manifest.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static volatile LONG sent,skipped;
static void __attribute__((naked)) sent_return(void){__asm__ __volatile__("incl _sent\n\tret");}
static void __attribute__((naked)) skipped_return(void){__asm__ __volatile__("incl _skipped\n\tret");}
/* Call the actual x86 stub with its native ESI ABI. Caller-saved registers,
 * SIMD and the stack must survive even on repeated deferrals. */
static void run(unsigned char *request){
    __asm__ __volatile__("pushl %%esi\n\tmovl %0,%%esi\n\tcall _manifest_gate\n\tpopl %%esi"
        : : "r"(request) : "memory","cc");
}
static void set_word(unsigned char *p,unsigned n){memcpy(p,&n,4);}
int main(void){
    unsigned char *image=VirtualAlloc(NULL,0x310000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    CHECK(image);unsigned char *a=image+0x30aa40,*b=image+0x30abcf;
    memcpy(a,send_guard,sizeof(send_guard));memcpy(b,next_guard,sizeof(next_guard));
    for(unsigned i=0;i<sizeof(send_guard);i++){a[i]^=1;CHECK(!av_live_manifest_install((uintptr_t)image));a[i]^=1;}
    for(unsigned i=0;i<sizeof(next_guard);i++){b[i]^=1;CHECK(!av_live_manifest_install((uintptr_t)image));b[i]^=1;}
    DWORD old;CHECK(VirtualProtect(image,0x310000,PAGE_EXECUTE_READ,&old));
    CHECK(av_live_manifest_install((uintptr_t)image));CHECK(!av_live_manifest_install((uintptr_t)image));
    CHECK(a[17]==0xe9&&a[22]==0x90&&!memcmp(a,send_guard,17)&&!memcmp(a+23,send_guard+23,sizeof(send_guard)-23));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(a,&info,sizeof(info))&&info.Protect==PAGE_EXECUTE_READ);
    int32_t rel;memcpy(&rel,a+18,4);CHECK((uintptr_t)(a+22)+rel==(uintptr_t)manifest_gate);
    resume_send=(uintptr_t)sent_return;resume_next=(uintptr_t)skipped_return;
    unsigned char request[0xc8]={0};memcpy(request,"Manifest.dat",13);
    set_word(request+16,12);set_word(request+20,15);set_word(request+0xb8,13);
    for(unsigned i=0;i<1000;i++)run(request);
    CHECK(skipped==1000&&sent==0&&request[0xa8]==0);
    av_live_manifest_admission(1);run(request);
    CHECK(sent==1&&request[0xa8]==1&&av_live_manifest_status[3]==1);
    av_live_manifest_admission(0);run(request); /* Native retries keep ownership. */
    CHECK(sent==2&&request[0xa8]==2&&av_live_manifest_status[3]==1);
    set_word(request+0xa8,0);set_word(request+0xb8,12);run(request);
    CHECK(sent==3); /* Other request types never wait. */
    set_word(request+0xa8,0);set_word(request+0xb8,13);request[0]='m';run(request);
    CHECK(sent==4); /* Other live paths never wait. */
    request[0]='M';set_word(request+0xa8,0);run(request);
    CHECK(skipped==1001&&sent==4&&request[0xa8]==0); /* Shutdown/auth loss. */
    av_live_manifest_admission(1);run(request);CHECK(sent==5&&request[0xa8]==1);
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("PASS manifest gate: 64 guards, RX restoration, real x86 ABI, 1000 deferrals, admission, auth loss, retries and unrelated requests");
    return 0;
}
