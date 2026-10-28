#include <stdio.h>
#include <stdlib.h>
#include "ladder_leagues.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
/* The original VirtualQuery-only decision: the working-set path must agree. */
static int reference(uintptr_t start,size_t length,int write) {
    uintptr_t end=start+length;
    if(start<0x10000 || end<start || end>UINT32_MAX) return 0;
    while(start<end) {
        MEMORY_BASIC_INFORMATION r;uintptr_t next;
        if(!VirtualQuery((void *)start,&r,sizeof(r)) || r.State!=MEM_COMMIT || !av_page_accessible(r.Protect,write)) return 0;
        next=(uintptr_t)r.BaseAddress+r.RegionSize;if(next<=start) return 0;
        start=next<end?next:end;
    }
    return 1;
}
static void same(uintptr_t start,size_t length) {
    for(int write=0;write<2;write++) {
        WritableRange cache={0};
        /* Shared by the delivery and hook checks: resident implies accepted. */
        CHECK(!av_pages_resident(start,start+length,write) || reference(start,length,write));
        CHECK(memory(start,length,write)==reference(start,length,write));
        CHECK(memory_range(start,length,write,&cache)==reference(start,length,write));
    }
}
static double microseconds(LARGE_INTEGER a,LARGE_INTEGER b,LARGE_INTEGER f,unsigned n) {
    return 1e6*(double)(b.QuadPart-a.QuadPart)/(double)f.QuadPart/n;
}
int main(void) {
    SYSTEM_INFO system;GetSystemInfo(&system);CHECK(system.dwPageSize==4096);
    /* Layout: touched RW | untouched RW | RO | guard | no access | reserved. */
    unsigned char *p=VirtualAlloc(NULL,8*4096,MEM_RESERVE,PAGE_NOACCESS);DWORD old;CHECK(p);
    CHECK(VirtualAlloc(p,5*4096,MEM_COMMIT,PAGE_READWRITE));
    p[0]=1;p[4095]=1;p[2*4096]=2;
    CHECK(VirtualProtect(p+2*4096,4096,PAGE_READONLY,&old));
    CHECK(VirtualProtect(p+3*4096,4096,PAGE_READWRITE|PAGE_GUARD,&old));
    CHECK(VirtualProtect(p+4*4096,4096,PAGE_NOACCESS,&old));
    uintptr_t b=(uintptr_t)p;
    for(unsigned page=0;page<6;page++) {same(b+page*4096,4);same(b+page*4096+4092,8);same(b+page*4096,4096);}
    same(b,2*4096);same(b,5*4096);same(b+4000,200);same(b,17*4096);
    CHECK(memory(b,4096,1)&&memory(b+4096,4096,1)&&memory(b+2*4096,4,0)&&!memory(b+2*4096,4,1));
    CHECK(!memory(b+3*4096,4,0)&&!memory(b+4*4096,4,0)&&!memory(b+5*4096,4,0));
    MEMORY_BASIC_INFORMATION guard;CHECK(VirtualQuery(p+3*4096,&guard,sizeof(guard))&&(guard.Protect&PAGE_GUARD));
    /* Image code: readable, never writable. */
    uintptr_t code=(uintptr_t)(void *)&main;same(code,16);CHECK(memory(code,16,0)&&!memory(code,16,1));
    CHECK(!memory(0x1000,4,0)&&!memory(UINT32_MAX-2,8,0));
    CHECK(VirtualFree(p,0,MEM_RELEASE));
    /* A large committed heap-like region: VirtualQuery measures all of it. */
    size_t size=256u<<20;unsigned char *big=VirtualAlloc(NULL,size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(big);
    for(size_t i=0;i<size;i+=4096) big[i]=1;
    LARGE_INTEGER f,t0,t1,t2;QueryPerformanceFrequency(&f);unsigned n=200;volatile int sink=0;
    QueryPerformanceCounter(&t0);
    for(unsigned i=0;i<n;i++) sink+=reference((uintptr_t)big+4096*i,0x24,1);
    QueryPerformanceCounter(&t1);
    for(unsigned i=0;i<n;i++) sink+=memory((uintptr_t)big+4096*i,0x24,1);
    QueryPerformanceCounter(&t2);CHECK(sink==2*(int)n);
    printf("256 MB region, per check: VirtualQuery %.1f us, working set %.1f us\n",
        microseconds(t0,t1,f,n),microseconds(t1,t2,f,n));
    CHECK(VirtualFree(big,0,MEM_RELEASE));
    puts("League memory checks: identical decisions for resident, untouched, read-only, guard, no-access, reserved and image pages; PASS");
    return 0;
}
