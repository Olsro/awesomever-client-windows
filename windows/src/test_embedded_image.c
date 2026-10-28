/* Structural rejection tests. Seals and pinned original hashes are exercised
 * separately by the Windows whole-image verifier. Inputs stay in local labs. */
#include "embedded_image.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint32_t word(const unsigned char *p){uint32_t v;memcpy(&v,p,4);return v;}
static unsigned short half(const unsigned char *p){unsigned short v;memcpy(&v,p,2);return v;}
static unsigned char *load(const char *path,size_t *size){
    FILE *f=fopen(path,"rb");assert(f);assert(!fseek(f,0,SEEK_END));long n=ftell(f);assert(n>0&&n<=64*1024*1024);rewind(f);
    unsigned char *b=malloc((size_t)n);assert(b&&fread(b,1,(size_t)n,f)==(size_t)n);fclose(f);*size=(size_t)n;return b;
}
static void rejected(unsigned char *b,size_t n,size_t offset){
    unsigned char saved=b[offset],*out=NULL;size_t length=0;b[offset]^=0x80;
    assert(!av_embedded_recover(b,n,&out,&length)&&!out&&!length);b[offset]=saved;
}
int main(int argc,char **argv){
    assert(argc==3);size_t n,original_n,length=0;unsigned char *b=load(argv[1],&n),*expected=load(argv[2],&original_n),*out=NULL;
    assert(av_embedded_recover(b,n,&out,&length)&&length==original_n&&!memcmp(out,expected,length));free(out);
    uint32_t nt=word(b+60),opt=nt+24,table=opt+224;unsigned old_count=half(expected+word(expected+60)+6),count=half(b+nt+6);
    size_t offsets[]={0,nt+4,opt+28,opt+32,opt+70,opt+96+9*8,table+12,table+36,
        table+40*old_count+12,table+40*old_count+36,n-80,n-80+16,n-80+20,n-80+24,n-80+28,n-80+32,n-80+36,n-80+40,n-80+44};
    for(unsigned i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++)rejected(b,n,offsets[i]);
    uint32_t entry_raw=word(b+table+40*(count-2)+20),meta_raw=word(b+table+40*(count-1)+20);
    rejected(b,n,entry_raw);rejected(b,n,entry_raw+16);rejected(b,n,entry_raw+23);
    rejected(b,n,meta_raw+12); /* original import descriptor */
    /* A new import must never write into the original game's IAT. */
    uint32_t pos=meta_raw;while(word(b+pos)||word(b+pos+12)||word(b+pos+16)){
        if(word(b+pos+16)>=word(expected+word(expected+60)+24+56))break;
        pos+=20;
    }
    uint32_t saved=word(b+pos+16),old_iat=word(b+meta_raw+16);memcpy(b+pos+16,&old_iat,4);
    assert(!av_embedded_recover(b,n,&out,&length));memcpy(b+pos+16,&saved,4);
    assert(!av_embedded_recover(b,n-1,&out,&length));
    for(size_t short_n=0;short_n<592;short_n++)assert(!av_embedded_recover(b,short_n,&out,&length));
    /* Original body corruption is reconstructed, not hidden by the envelope.
     * The whole-image verifier must then reject its changed pinned hash. */
    uint32_t headers=word(b+opt+60);b[headers+64]^=1;
    assert(av_embedded_recover(b,n,&out,&length)&&memcmp(out,expected,length));free(out);b[headers+64]^=1;
    free(b);free(expected);puts("PASS embedded structure: reconstruction, 24 targeted changes, truncated inputs, original body remains hash-visible");return 0;
}
