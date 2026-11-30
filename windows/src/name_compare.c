/* AwesomEver module: a faster comparison used to order names, preserving the exact original ordering rules.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710 name ordering. Compare allocated 16-byte blocks with SSE2,
 * preserving ASCII case folding, signed-byte ordering, embedded NUL termination
 * and the original space/underscore precedence. No name/object state is cached. */
#include "name_compare.h"
#include <windows.h>
#include <emmintrin.h>
#include <stdint.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
typedef struct {union {char local[16];const char *heap;} data;uint32_t length,capacity;} Name;
static unsigned char fold(unsigned char x){return x>='a'&&x<='z'?x-32:x;}
static unsigned char less(unsigned char a,unsigned char b){
    a=a==' '?30:a=='_'?31:a;b=b==' '?30:b=='_'?31:b;
    return (int8_t)a<(int8_t)b;
}
static __attribute__((target("sse2"),noinline,force_align_arg_pointer,used)) unsigned char compare_body(const Name *a,const Name *b){
    const unsigned char *x=(const unsigned char *)(a->capacity<16?a->data.local:a->data.heap);
    const unsigned char *y=(const unsigned char *)(b->capacity<16?b->data.local:b->data.heap);
    unsigned char ca,cb;
    /* SSO owns 16 bytes; a heap string owns capacity+1 bytes. Stop at
     * the first NUL, even when unused capacity contains arbitrary bytes. */
    uint32_t nx=a->capacity<16?16:a->capacity==UINT32_MAX?0:a->capacity+1;
    uint32_t ny=b->capacity<16?16:b->capacity==UINT32_MAX?0:b->capacity+1;
    uint32_t n=nx<ny?nx:ny;
    const __m128i low=_mm_set1_epi8('a'-1),high=_mm_set1_epi8('z'+1),offset=_mm_set1_epi8(32),zero=_mm_setzero_si128();
    while(n>=16){
        __m128i u=_mm_loadu_si128((const __m128i *)x),v=_mm_loadu_si128((const __m128i *)y);
        u=_mm_sub_epi8(u,_mm_and_si128(offset,_mm_and_si128(_mm_cmpgt_epi8(u,low),_mm_cmpgt_epi8(high,u))));
        v=_mm_sub_epi8(v,_mm_and_si128(offset,_mm_and_si128(_mm_cmpgt_epi8(v,low),_mm_cmpgt_epi8(high,v))));
        unsigned mask=(~(unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(u,v))&65535u)|(unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(u,zero));
        if(mask){unsigned j=(unsigned)__builtin_ctz(mask);ca=fold(x[j]);cb=fold(y[j]);return ca==cb?0:less(ca,cb);}
        x+=16;y+=16;n-=16;
    }
    for(;;){ca=fold(*x++);cb=fold(*y++);if(ca!=cb)return less(ca,cb);if(!ca)return 0;}
}


/* The owned native helper is an internal, compiler-specialized call. Its
 * callers keep XMM values live across it (e.g. XMM2 at 0052926c), despite
 * ordinary Win32 ABI rules. Preserve every XMM register, not just the standard
 * nonvolatile GPRs. Unaligned moves support all native stack alignments. */
static __attribute__((naked,fastcall)) unsigned char compare_vector(const Name *a,const Name *b){
    (void)a;(void)b;
    __asm__ volatile(
        "sub $128,%esp\n\t"
        "movdqu %xmm0,0(%esp)\n\t"
        "movdqu %xmm1,16(%esp)\n\t"
        "movdqu %xmm2,32(%esp)\n\t"
        "movdqu %xmm3,48(%esp)\n\t"
        "movdqu %xmm4,64(%esp)\n\t"
        "movdqu %xmm5,80(%esp)\n\t"
        "movdqu %xmm6,96(%esp)\n\t"
        "movdqu %xmm7,112(%esp)\n\t"
        "push %edx\n\tpush %ecx\n\tcall _compare_body\n\tpop %ecx\n\tpop %edx\n\t"
        "movdqu 0(%esp),%xmm0\n\t"
        "movdqu 16(%esp),%xmm1\n\t"
        "movdqu 32(%esp),%xmm2\n\t"
        "movdqu 48(%esp),%xmm3\n\t"
        "movdqu 64(%esp),%xmm4\n\t"
        "movdqu 80(%esp),%xmm5\n\t"
        "movdqu 96(%esp),%xmm6\n\t"
        "movdqu 112(%esp),%xmm7\n\t"
        "add $128,%esp\n\tret");
}


/* Most unrelated keys differ immediately. Keep that path scalar, without
 * touching XMM registers or paying for the vector register save/restore. */
/* Immutable byte mappings avoid several unpredictable branches on the hot
 * first-character path. Compare folded equality BEFORE rank: space and byte
 * 30 (likewise underscore and byte 31) have equal ranks but are not equal keys.
 * High bytes retain the native signed-byte ordering. */
static const unsigned char fold_first[256]={
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
    32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,
    48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,
    64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,
    80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,
    96,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,
    80,81,82,83,84,85,86,87,88,89,90,123,124,125,126,127,
    128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,
    144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,
    160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,
    176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,
    192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,
    208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,
    224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,
    240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255,
};
static const signed char rank_first[256]={
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
    30,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,
    48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,
    64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,
    80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,31,
    96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,
    112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,
    -128,-127,-126,-125,-124,-123,-122,-121,-120,-119,-118,-117,-116,-115,-114,-113,
    -112,-111,-110,-109,-108,-107,-106,-105,-104,-103,-102,-101,-100,-99,-98,-97,
    -96,-95,-94,-93,-92,-91,-90,-89,-88,-87,-86,-85,-84,-83,-82,-81,
    -80,-79,-78,-77,-76,-75,-74,-73,-72,-71,-70,-69,-68,-67,-66,-65,
    -64,-63,-62,-61,-60,-59,-58,-57,-56,-55,-54,-53,-52,-51,-50,-49,
    -48,-47,-46,-45,-44,-43,-42,-41,-40,-39,-38,-37,-36,-35,-34,-33,
    -32,-31,-30,-29,-28,-27,-26,-25,-24,-23,-22,-21,-20,-19,-18,-17,
    -16,-15,-14,-13,-12,-11,-10,-9,-8,-7,-6,-5,-4,-3,-2,-1,
};

static __attribute__((target("no-sse,no-sse2"),fastcall,noinline)) unsigned char compare(const Name *a,const Name *b){
    const unsigned char *x=(const unsigned char *)(a->capacity<16?a->data.local:a->data.heap);
    const unsigned char *y=(const unsigned char *)(b->capacity<16?b->data.local:b->data.heap);
    unsigned char ca=fold_first[*x],cb=fold_first[*y];
    if(ca!=cb)return rank_first[ca]<rank_first[cb];
    if(!ca)return 0;
    return compare_vector(a,b);
}

static const unsigned char compare_guard[]={
    0x56,0x8b,0xf1,0x57,0x8b,0xfa,0x83,0x7e,0x14,0x10,0x72,0x02,0x8b,0x36,0x83,0x7f,
    0x14,0x10,0x72,0x02,0x8b,0x3f,0x8a,0x16,0x8d,0x42,0x9f,0x3c,0x19,0x77,0x03,0x80,
    0xc2,0xe0,0x8a,0x0f,0x8d,0x41,0x9f,0x3c,0x19,0x77,0x03,0x80,0xc1,0xe0,0x3a,0xd1,
    0x75,0x0d,0x84,0xc9,0x74,0x04,0x46,0x47,0xeb,0xdc,0x5f,0x32,0xc0,0x5e,0xc3,0xbe,
    0x1f,0x00,0x00,0x00,0x53,0x80,0xfa,0x20,0x75,0x04,0xb3,0x1e,0xeb,0x09,0x80,0xfa,
    0x5f,0x0f,0xb6,0xda,0x0f,0x44,0xde,0x80,0xf9,0x20,0x75,0x0b,0xb0,0x1e,0x3a,0xd8,
    0x5b,0x5f,0x0f,0x9c,0xc0,0x5e,0xc3,0x80,0xf9,0x5f,0x0f,0xb6,0xc1,0x0f,0x44,0xc6,
    0x3a,0xd8,0x5b,0x5f,0x0f,0x9c,0xc0,0x5e,0xc3,
};
_Static_assert(sizeof(Name)==24,"Owned std::string layout");
__declspec(dllexport) volatile LONG av_name_compare_status[3]={1};
int av_name_compare_install(uintptr_t image){
    const uintptr_t site=image+0xff980;
    if(av_name_compare_status[2] || memcmp((const void *)site,compare_guard,sizeof(compare_guard)))return 0;
    if(!IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE))return 1;
    av_name_compare_status[1]=1;
    DWORD protection,restored;unsigned char jump[5]={0xe9};
    uint32_t rel=(uint32_t)(uintptr_t)compare-(uint32_t)site-5;memcpy(jump+1,&rel,4);
    if(!VirtualProtect((void *)site,5,PAGE_EXECUTE_READWRITE,&protection))return 0;
    memcpy((void *)site,jump,5);
    if(!FlushInstructionCache(GetCurrentProcess(),(const void *)site,5)||
       !VirtualProtect((void *)site,5,protection,&restored)){
        TerminateProcess(GetCurrentProcess(),99);ExitProcess(99);
    }
    InterlockedExchange(&av_name_compare_status[2],1);return 1;
}
