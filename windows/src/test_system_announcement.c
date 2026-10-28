#include "system_announcement.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
typedef void *(__attribute__((fastcall)) *Label)(void *,void *,void *,void *,int);
static Label label;static unsigned calls;static wchar_t shown[65];static const void *wanted_message;
static void *__attribute__((fastcall)) construct(void *output,void *unused,const wchar_t *author) {
    (void)unused;wcscpy((wchar_t *)output,author);return output;
}
static void __attribute__((fastcall)) callbacks(void *receiver,void *unused,const void *message) {
    (void)unused;CHECK(receiver==(void *)0x1234);CHECK(message==wanted_message);calls++;
    CHECK(label(NULL,NULL,shown,NULL,0)==shown);
}
static __attribute__((naked)) void invoke(void *scope,void *receiver,const void *message,const unsigned char *frame) {
    (void)scope;(void)receiver;(void)message;(void)frame;
    __asm__ volatile("push %edi\n\tmov 20(%esp),%edi\n\tmov 12(%esp),%ecx\n\tpush 16(%esp)\n\tcall *12(%esp)\n\tpop %edi\n\tret");
}
static void jump(unsigned char *where,uintptr_t target) {
    uint32_t rel=(uint32_t)target-(uint32_t)(uintptr_t)where-5;where[0]=0xe9;memcpy(where+1,&rel,4);
}
static void *target(unsigned char *call){int32_t rel;memcpy(&rel,call+1,4);return call+5+rel;}
int main(void) {
    unsigned char *image=VirtualAlloc(NULL,0x400000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    const unsigned char dispatch[]={0x8b,0x4b,0x04,0x50,0x8b,0x49,0x5c,0xe8,0x90,0xe8,0xff,0xff};
    const unsigned char site[]={0x6a,0x00,0x8d,0x4d,0xd8,0x51,0x8d,0x4d,0xc0,0x51,0x8b,0xc8,0xe8,0x52,0xf8,0x1d,0x00};
    memcpy(image+0x31e3a4,dispatch,sizeof(dispatch));memcpy(image+0x35fe5d,site,sizeof(site));
    for(unsigned i=0;i<sizeof(dispatch);i++){image[0x31e3a4+i]^=1;CHECK(!av_system_announcement_install((uintptr_t)image));image[0x31e3a4+i]^=1;}
    for(unsigned i=0;i<sizeof(site);i++){image[0x35fe5d+i]^=1;CHECK(!av_system_announcement_install((uintptr_t)image));image[0x35fe5d+i]^=1;}
    jump(image+0x31cc40,(uintptr_t)callbacks);jump(image+0x6a9f0,(uintptr_t)construct);
    DWORD old;CHECK(VirtualProtect(image,0x400000,PAGE_EXECUTE_READ,&old));
    CHECK(av_system_announcement_install((uintptr_t)image));CHECK(!av_system_announcement_install((uintptr_t)image));
    MEMORY_BASIC_INFORMATION protection;CHECK(VirtualQuery(image+0x31e3ab,&protection,sizeof(protection)));CHECK(protection.Protect==PAGE_EXECUTE_READ);
    CHECK(VirtualQuery(image+0x35fe69,&protection,sizeof(protection)));CHECK(protection.Protect==PAGE_EXECUTE_READ);
    label=(Label)target(image+0x35fe69);void *scope=target(image+0x31e3ab);
    unsigned char frame[128]={4,2,6};memset(frame+8,0xff,8);frame[8]=0xfe;frame[24]=6;frame[26]=8;
    memcpy(frame+32,"Hello",6);memcpy(frame+38,"Équipe",8);wanted_message="Hello";
    invoke(scope,(void *)0x1234,wanted_message,frame);CHECK(calls==1);CHECK(!wcscmp(shown,L"Équipe"));
    frame[38]=0xff;invoke(scope,(void *)0x1234,wanted_message,frame);CHECK(calls==2);CHECK(!wcscmp(shown,L"AwesomEver"));
    label(NULL,NULL,shown,NULL,0);CHECK(!wcscmp(shown,L"AwesomEver"));
    CHECK(VirtualFree(image,0,MEM_RELEASE));puts("System announcement x86 dispatch, author scope and guarded hooks passed.");return 0;
}
