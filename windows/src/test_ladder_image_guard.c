#include "ladder_image_guard.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
 uint8_t p[10]={0x55,0x8b,0xec,0x6a,0xff,0x68};uint32_t bases[]={0x400000,0x14000000,0x7f000000,0xfe000000};unsigned i,j;
 for(i=0;i<4;i++) {
  uint32_t target=bases[i]+0xa2619f;for(j=0;j<4;j++)p[6+j]=(uint8_t)(target>>(8*j));
  assert(av_ladder_completion_prefix(p,10,bases[i]));
  assert(!av_ladder_completion_prefix(p,10,bases[i]+0x10000));
  p[7]^=1;assert(!av_ladder_completion_prefix(p,10,bases[i]));p[7]^=1;
 }
 p[0]^=1;assert(!av_ladder_completion_prefix(p,10,bases[3]));p[0]^=1;
 assert(!av_ladder_completion_prefix(p,9,bases[3]));assert(!av_ladder_completion_prefix(NULL,10,bases[3]));
 assert(!av_ladder_completion_prefix(p,10,0));assert(!av_ladder_completion_prefix(p,10,UINT32_MAX));
 printf("{\"passed\":true,\"relocatedBases\":4,\"scenarios\":17}\n");return 0;
}
