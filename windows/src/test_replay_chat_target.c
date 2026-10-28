#include <stdio.h>
#include <stdlib.h>
#include "replay_chat_target.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
int main(void){
    for(unsigned i=0;i<sizeof(all_targets)/sizeof(all_targets[0]);i++)
        CHECK(av_replay_chat_target_is_all(all_targets[i],L"All"));
    CHECK(av_replay_chat_target_is_all(L"tOuS",L"All"));
    CHECK(av_replay_chat_target_is_all(L"ALL",L"All"));
    const WCHAR *other[]={L"Team",L"Game",L"\u00c9quipe",L"Equipo",L"Squadra",L"Time",
        L"\u041a\u043e\u043c\u0430\u043d\u0434\u043d\u044b\u0439 \u0447\u0430\u0442",L"\u6218\u961f",
        L"",L"Tous!",L"All players",L"Allemaal extra",L"Unknown"};
    for(unsigned i=0;i<sizeof(other)/sizeof(other[0]);i++)
        CHECK(!av_replay_chat_target_is_all(other[i],L"All"));
    CHECK(!av_replay_chat_target_is_all(NULL,L"All"));
    unsigned char *image=VirtualAlloc(NULL,0xb70000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    unsigned char *block=image+0x3bb783;uint32_t literal=(uint32_t)(uintptr_t)(image+0xb6b2b0);
    memcpy(block,target_guard,sizeof(target_guard));memcpy(block+1,&literal,4);
    memcpy((void *)(uintptr_t)literal,L"All",8);
    for(unsigned i=0;i<sizeof(target_guard);i++){
        block[i]^=1;CHECK(!av_replay_chat_target_install((uintptr_t)image));block[i]^=1;
    }
    image[0xb6b2b0]^=1;CHECK(!av_replay_chat_target_install((uintptr_t)image));image[0xb6b2b0]^=1;
    unsigned char before[sizeof(target_guard)];memcpy(before,block,sizeof(before));
    DWORD old;CHECK(VirtualProtect(image,0xb70000,PAGE_EXECUTE_READ,&old));
    CHECK(av_replay_chat_target_install((uintptr_t)image));
    uint32_t rel;memcpy(&rel,block+8,4);
    CHECK((uint32_t)(uintptr_t)(block+12)+rel==(uint32_t)(uintptr_t)av_replay_chat_target_is_all);
    CHECK(!memcmp(before,block,8)&&!memcmp(before+12,block+12,sizeof(before)-12));
    CHECK(!memcmp((void *)(uintptr_t)literal,L"All",8));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(block,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(!av_replay_chat_target_install((uintptr_t)image));CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("PASS replay chat: all 9 languages, team/system/unknown unchanged, 23 guard refusals, relocated call, RX restored");
    return 0;
}
