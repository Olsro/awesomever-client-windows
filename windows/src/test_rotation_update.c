#include <stdio.h>
#include <stdlib.h>
#include "rotation_update.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static unsigned applied;
static void *expected_profile;
static const uint32_t *expected_incoming;
static void __attribute__((thiscall)) original_stub(void *profile,const uint32_t *incoming) {
    CHECK(profile==expected_profile&&incoming==expected_incoming);applied++;
    memcpy((unsigned char *)profile+0x150,incoming,12);
}
static void put(void *p,uint32_t n){memcpy(p,&n,4);}
static void unlock(unsigned char *p,uint32_t id,const char *name) {
    memset(p,0,UNLOCK_BYTES);put(p+0x18,id);
    size_t n=strlen(name);CHECK(n<=15);memcpy(p+0x1c,name,n+1);put(p+0x2c,(uint32_t)n);put(p+0x30,15);
}
static void vector(uint32_t *v,void *p,size_t n){v[0]=(uint32_t)(uintptr_t)p;v[1]=v[0]+(uint32_t)n*UNLOCK_BYTES;v[2]=v[1];}
int main(void) {
    unsigned char x[2*UNLOCK_BYTES],y[2*UNLOCK_BYTES],profile[0x168]={0};uint32_t a[3],b[3],empty[3]={0};
    unlock(x,672,"Cowboy");unlock(x+UNLOCK_BYTES,971,"Poacher");memcpy(y,x,sizeof(x));
    vector(a,x,2);vector(b,y,2);CHECK(same_rotation(a,b));CHECK(same_rotation(empty,empty));
    const unsigned fields[]={0x18,0x1c,0x34,0x38,0x40,0x44};
    for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++){y[fields[i]]^=1;CHECK(!same_rotation(a,b));y[fields[i]]^=1;}
    /* Different allocation/capacity and ownership bits are not XML changes. */
    y[0x3c]=1;y[0x3d]=1;CHECK(same_rotation(a,b));
    const char name[]="A character with a heap-allocated name";
    put(x+0x1c,(uint32_t)(uintptr_t)name);put(x+0x2c,sizeof(name)-1);put(x+0x30,sizeof(name));
    char copy[sizeof(name)];memcpy(copy,name,sizeof(name));put(y+0x1c,(uint32_t)(uintptr_t)copy);put(y+0x2c,sizeof(name)-1);put(y+0x30,2*sizeof(name));
    CHECK(same_rotation(a,b));copy[0]='a';CHECK(!same_rotation(a,b));copy[0]='A';
    put(y+0x2c,513);CHECK(!same_rotation(a,b));put(y+0x2c,sizeof(name)-1);
    vector(b,y,1);CHECK(!same_rotation(a,b));vector(b,y,2);
    b[1]--;CHECK(!same_rotation(a,b));vector(b,y,2);b[2]--;CHECK(!same_rotation(a,b));vector(b,y,2);
    CHECK(!same_rotation(a,empty));
    unsigned char *image=VirtualAlloc(NULL,0x180000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    const unsigned char site[]={0x8b,0x4e,0x1c,0x8d,0x45,0xc8,0x50,0xe8,0x8e,0xbf,0x08,0x00,0xc7,0x45,0xfc,0xff};
    const unsigned char entry[]={0x55,0x8b,0xec,0x83,0xec,0x08,0x8b,0xc1,0x53,0x56,0x8b,0xb0,0x50,0x01};
    memcpy(image+CALL_SITE-7,site,sizeof(site));memcpy(image+APPLY_RVA,entry,sizeof(entry));
    for(unsigned i=0;i<sizeof(site);i++){image[CALL_SITE-7+i]^=1;CHECK(!av_rotation_update_install((uintptr_t)image));image[CALL_SITE-7+i]^=1;}
    for(unsigned i=0;i<sizeof(entry);i++){image[APPLY_RVA+i]^=1;CHECK(!av_rotation_update_install((uintptr_t)image));image[APPLY_RVA+i]^=1;}
    DWORD protection;CHECK(VirtualProtect(image,0x180000,PAGE_EXECUTE_READ,&protection));CHECK(av_rotation_update_install((uintptr_t)image));CHECK(!av_rotation_update_install((uintptr_t)image));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+CALL_SITE,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    int32_t rel;memcpy(&rel,image+CALL_SITE+1,4);
    void (__attribute__((thiscall)) *hook)(void *,const uint32_t *)=(void *)(image+CALL_SITE+5+rel);
    apply_original=original_stub;expected_profile=profile;expected_incoming=b;
    /* Initial add, exact duplicate, metadata change, then expiry to empty. */
    hook(profile,b);CHECK(applied==1);hook(profile,b);CHECK(applied==1);
    memcpy(profile+0x150,a,12);put(y+0x34,123);hook(profile,b);CHECK(applied==2);
    expected_incoming=empty;hook(profile,empty);CHECK(applied==3);hook(profile,empty);CHECK(applied==3);
    /* A replaced full profile is compared afresh; no cached snapshot suppresses it. */
    memcpy(profile+0x150,a,12);hook(profile,empty);CHECK(applied==4);
    expected_incoming=b;hook(profile,b);CHECK(applied==5);
    CHECK(av_rotation_update_status[1]==2&&av_rotation_update_status[2]==5&&av_rotation_update_status[3]==1);
    CHECK(VirtualFree(image,0,MEM_RELEASE));puts("Rotation update: semantic equality, changed rights, expiry, profile replacement, byte guards, RX restoration and x86 thiscall ABI passed.");return 0;
}
