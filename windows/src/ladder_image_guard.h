#ifndef AWESOMEVER_LADDER_IMAGE_GUARD_H
#define AWESOMEVER_LADDER_IMAGE_GUARD_H
#include <stddef.h>
#include <stdint.h>
/* The Windows loader relocates the exception-handler operand in the verified
 * original prologue. Check its relative target, never an unrelocated address. */
static inline int av_ladder_completion_prefix(const uint8_t *p,size_t n,uint32_t image) {
    static const uint8_t code[6]={0x55,0x8b,0xec,0x6a,0xff,0x68};uint32_t target;unsigned i;
    if(!p || n!=10 || image<0x10000 || image>UINT32_MAX-0xa2619f) return 0;
    for(i=0;i<6;i++) if(p[i]!=code[i]) return 0;
    target=(uint32_t)p[6]|((uint32_t)p[7]<<8)|((uint32_t)p[8]<<16)|((uint32_t)p[9]<<24);
    return target==image+0xa2619f;
}
#endif
