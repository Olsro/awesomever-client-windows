#include <stdio.h>
#include <stdlib.h>
#include "config_keys.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
int main(void){
    unsigned char *image=VirtualAlloc(NULL,0xb60000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    CHECK(image);
    unsigned char *site=image+0x1f52a5;
    uint32_t key=(uint32_t)(uintptr_t)(image+0xb50f84);
    memcpy(site,config_key_guard,sizeof(config_key_guard));memcpy(site+1,&key,4);
    memcpy(image+0xb50f84,"advancedEffects",16);
    for(unsigned i=0;i<sizeof(config_key_guard);i++){
        site[i]^=1;CHECK(!av_config_keys_install((uintptr_t)image));site[i]^=1;
    }
    image[0xb50f84]^=1;CHECK(!av_config_keys_install((uintptr_t)image));image[0xb50f84]^=1;
    CHECK(memcmp((const void *)(uintptr_t)key,"advancedeffects",15)!=0);
    DWORD old;CHECK(VirtualProtect(image,0xb60000,PAGE_EXECUTE_READ,&old));
    CHECK(av_config_keys_install((uintptr_t)image));
    memcpy(&key,site+1,4);
    CHECK(!memcmp((const void *)(uintptr_t)key,"advancedeffects",15));
    CHECK(!memcmp(image+0xb50f84,"advancedEffects",16));
    CHECK(site[0]==0x68 && !memcmp(site+5,config_key_guard+5,sizeof(config_key_guard)-5));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(site,&info,sizeof(info)));
    CHECK(info.Protect==PAGE_EXECUTE_READ);
    CHECK(!av_config_keys_install((uintptr_t)image));
    CHECK(VirtualFree(image,0,MEM_RELEASE));
    puts("PASS config key: relocated operand, 39 guard mismatches, shared name intact, RX restored");
    return 0;
}
