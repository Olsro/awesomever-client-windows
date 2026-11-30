/* AwesomEver module: in the memory-launch profile the patch code is not a
 * file on disk; the launcher places it in a private block of memory. This
 * module verifies that block once (identifier, size, committed, executable
 * but never writable) so the rest of the patch can treat it as pinned in
 * memory for the game's lifetime. In the direct-game profile nothing is
 * registered and the normal Windows pinning of on-disk code is used.
 * av_memory_code_register returns 1 when the block is valid — or when the
 * pointer is NULL, meaning direct-game, where no block is expected — and 0
 * when the launcher's block fails validation, which stops the install. */
#include "code_lifetime.h"
#include <string.h>
typedef struct {char magic[8];uint32_t size,base,length,game,flags;} MemoryContext;
static uintptr_t allocation;
static size_t allocation_size;
int av_memory_code_register(const void *pointer) {
    if(!pointer)return 1;
    MEMORY_BASIC_INFORMATION info;
    if(allocation||!VirtualQuery(pointer,&info,sizeof(info))||info.State!=MEM_COMMIT||
       info.Protect&(PAGE_GUARD|PAGE_NOACCESS)||info.RegionSize<sizeof(MemoryContext)||
       (uintptr_t)pointer-(uintptr_t)info.BaseAddress>info.RegionSize-sizeof(MemoryContext))return 0;
    MemoryContext c;memcpy(&c,pointer,sizeof(c));
    uintptr_t self=(uintptr_t)av_memory_code_register;
    if(memcmp(c.magic,"AVMEM001",8)||c.size!=sizeof(c)||c.flags||!c.base||!c.length||c.length>64u*1024*1024||
       c.game!=(uintptr_t)GetModuleHandleW(NULL)||self<c.base||self-c.base>=c.length||c.base>UINT32_MAX-c.length)return 0;
    uintptr_t end=c.base+c.length;
    for(uintptr_t at=c.base;at<end;) {
        if(!VirtualQuery((void *)at,&info,sizeof(info))||info.State!=MEM_COMMIT||info.Type!=MEM_PRIVATE||
           info.AllocationBase!=(void *)(uintptr_t)c.base||info.Protect&(PAGE_GUARD|PAGE_NOACCESS)||
           (info.Protect&0xff)==PAGE_EXECUTE_READWRITE||info.RegionSize>end-at)return 0;
        at+=info.RegionSize;
    }
    allocation=c.base;allocation_size=c.length;return 1;
}
int av_memory_code_pin(uintptr_t address,HMODULE *module) {
    if(!module)return 0;
    if(allocation&&address>=allocation&&address-allocation<allocation_size) {
        MEMORY_BASIC_INFORMATION info;
        if(!VirtualQuery((void *)address,&info,sizeof(info))||info.AllocationBase!=(void *)allocation||
           info.State!=MEM_COMMIT||info.Type!=MEM_PRIVATE||(info.Protect&0xff)!=PAGE_EXECUTE_READ)return 0;
        *module=NULL;return 1;
    }
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCWSTR)address,module)!=0;
}
