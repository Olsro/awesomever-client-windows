/* Experimental live-vector scan. No names, pointers or results are cached.
 * Four independent length loads reduce the native loop's pointer dependency;
 * candidates retain original order, ASCII folding and embedded-NUL semantics. */
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include "upgrade_lookup.h"
typedef struct {union {unsigned char local[16];const unsigned char *heap;} data;uint32_t length,capacity;} UpgradeName;
static __attribute__((target("no-sse,no-sse2"),always_inline)) inline unsigned char upgrade_fold(unsigned char c){return c>='a'&&c<='z'?c-32:c;}
static __attribute__((target("no-sse,no-sse2"),always_inline)) inline int upgrade_equal(const UpgradeName *name,const unsigned char *key){
    const unsigned char *text=name->capacity<16?name->data.local:name->data.heap;
    for(;;){unsigned char a=upgrade_fold(*text++),b=upgrade_fold(*key++);if(a!=b)return 0;if(!a)return 1;}
}
__attribute__((target("no-sse,no-sse2"),noinline,used,fastcall))
uint32_t av_upgrade_scan(void *owner,const UpgradeName *key){
    void **items=*(void ***)((unsigned char *)owner+0x36c);
    void **end=*(void ***)((unsigned char *)owner+0x370);
    uint32_t count=(uint32_t)((uintptr_t)end-(uintptr_t)items)/4,i=0,length=key->length;
    const unsigned char *text=key->capacity<16?key->data.local:key->data.heap;
    while(count-i>=4){
        /* Preserve an early match even if a later slot is null during loading. */
        if(!items[i]||!items[i+1]||!items[i+2]||!items[i+3])break;
        const UpgradeName *a=(const UpgradeName *)((unsigned char *)items[i]+0x30);
        const UpgradeName *b=(const UpgradeName *)((unsigned char *)items[i+1]+0x30);
        const UpgradeName *c=(const UpgradeName *)((unsigned char *)items[i+2]+0x30);
        const UpgradeName *d=(const UpgradeName *)((unsigned char *)items[i+3]+0x30);
        unsigned mask=(a->length==length)|((b->length==length)<<1)|((c->length==length)<<2)|((d->length==length)<<3);
        while(mask){unsigned j=(unsigned)__builtin_ctz(mask);const UpgradeName *name=(const UpgradeName *)((unsigned char *)items[i+j]+0x30);
            if(upgrade_equal(name,text))return i+j;
            mask&=mask-1;
        }
        i+=4;
    }
    for(;i<count;i++){const UpgradeName *name=(const UpgradeName *)((unsigned char *)items[i]+0x30);
        if(name->length==length&&upgrade_equal(name,text))return i;
    }
    return count;
}

static const unsigned char scan_guard[]={
0x8b,0x8e,0x6c,0x03,0x00,0x00,0x8b,0x78,0x10,0x89,0x4d,0xa8,0x89,0x7d,0xac,0x89,0x4d,0xb8,0x8b,0x31,0x83,0xc6,0x30,0x39,0x7e,0x10,0x75,0x4b,0x83,0x78,0x14,0x10,0x72,0x04,0x8b,0x38,0xeb,0x02,0x8b,0xf8,0x83,0x7e,0x14,0x10,0x72,0x04,0x8b,0x36,0x66,0x90,0x8a,0x06,0x8d,0x48,0x9f,0x80,0xf9,0x19,0x77,0x02,0x04,0xe0,0x8a,0x17,0x8d,0x4a,0x9f,0x80,0xf9,0x19,0x77,0x03,0x80,0xc2,0xe0,0x3a,0xc2,0x75,0x0c,0x84,0xc0,0x0f,0x84,0x93,0x00,0x00,0x00,0x46,0x47,0xeb,0xd7,0x8b,0x45,0xb0,0x8b,0x4d,0xb8,0x8b,0x55,0xb4,0x8b,0x7d,0xac,0x43,0x83,0xc1,0x04,0x89,0x4d,0xb8,0x3b,0xda,0x72,0xa0,0x8b,0x75,0xa4
};
static uintptr_t scan_found __attribute__((used)),scan_missing __attribute__((used));
static int installed;
__declspec(dllexport) volatile LONG av_upgrade_lookup_status[2]={1};
static __attribute__((naked,used)) void scan_site(void){
    /* Keep the native SEH frame, logging and default/NULL fallback branches.
     * The scalar helper cannot touch XMM registers kept live by native callers. */
    __asm__ volatile("push %eax\n\tpush %edx\n\tpush %ecx\n\tpush %esi\n\tpush %edi\n\tmov %eax,%edx\n\tmov %esi,%ecx\n\tcall @av_upgrade_scan@8\n\tmov %eax,%ebx\n\tpop %edi\n\tpop %esi\n\tpop %ecx\n\tpop %edx\n\tpop %eax\n\tmov 0x36c(%esi),%ecx\n\tmov %ecx,-0x58(%ebp)\n\tcmp %edx,%ebx\n\tjb 1f\n\tjmp *_scan_missing\n1:\n\tjmp *_scan_found");
}
int av_upgrade_lookup_install(uintptr_t image){
    unsigned char *site=(unsigned char *)(image+0x55592e),patch[6]={0xe9,0,0,0,0,0x90};
    if(installed||memcmp(site,scan_guard,sizeof(scan_guard)))return 0;
    uint32_t rel=(uint32_t)(uintptr_t)scan_site-(uint32_t)(uintptr_t)site-5;memcpy(patch+1,&rel,4);
    DWORD old,restored;if(!VirtualProtect(site,sizeof(patch),PAGE_EXECUTE_READWRITE,&old))return 0;
    scan_found=image+0x555a18;scan_missing=image+0x5559a3;memcpy(site,patch,sizeof(patch));
    if(!FlushInstructionCache(GetCurrentProcess(),site,sizeof(patch))||!VirtualProtect(site,sizeof(patch),old,&restored)){
        TerminateProcess(GetCurrentProcess(),102);ExitProcess(102);
    }
    installed=1;InterlockedExchange(&av_upgrade_lookup_status[1],1);return 1;
}
