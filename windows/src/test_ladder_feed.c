#include "ladder_feed.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int condition, const char *why) { if (!condition) { fprintf(stderr,"FAIL: %s\n",why); exit(1); } }
static void rejected(const uint8_t *data,size_t size) {
    AvLadderSnapshot out,zero; memset(&out,0xa5,sizeof(out));memset(&zero,0,sizeof(zero));
    check(!av_ladder_decode(data,size,&out),"invalid packet accepted");
    check(!memcmp(&out,&zero,sizeof(out)),"partial output escaped on rejection");
}
static size_t load(const char *root,const char *name,uint8_t *buffer) {
    char path[4096]; FILE *file; size_t length;
    check(snprintf(path,sizeof(path),"%s/%s",root,name)<(int)sizeof(path),"fixture path too long");
    file=fopen(path,"rb");check(file!=NULL,"missing Java-produced synthetic fixture");
    length=fread(buffer,1,AV_LADDER_MAX_PACKET+1,file);check(!ferror(file),"fixture read failed");fclose(file);return length;
}
int main(int argc,char **argv) {
    uint8_t original[AV_LADDER_MAX_PACKET+1],mutated[AV_LADDER_MAX_PACKET+1];
    size_t size,i; AvLadderSnapshot out; unsigned n; uint32_t random=3280710;
    check(argc==2,"supply Java synthetic fixture directory");
    size=load(argv[1],"page.bin",original);check(av_ladder_decode(original,size,&out),"Java page rejected");
    check(out.population==350 && out.count==21 && out.from==190 && out.own_rank==200 && out.flags==0,"page/global-rank mismatch");
    check(out.rows[10].rank==200 && out.rows[10].points==9900,"own row mismatch");
    check(out.rows[10].name_bytes==strlen("Native fixture É🙂 <200>") && !memcmp(out.rows[10].name,"Native fixture É🙂 <200>",out.rows[10].name_bytes),"UTF-8 name mismatch");
    for(i=0;i<size;i++) rejected(original,i);
    memcpy(mutated,original,size);mutated[size]=0;rejected(mutated,size+1);
    memcpy(mutated,original,size);mutated[0]^=1;rejected(mutated,size);
    memcpy(mutated,original,size);mutated[16]=101;rejected(mutated,size);
    memcpy(mutated,original,size);mutated[44]=255;rejected(mutated,size);
    memcpy(mutated,original,size);mutated[32]=255;mutated[33]=255;rejected(mutated,size);
    memcpy(mutated,original,size);mutated[56+32]=255;mutated[56+33]=255;rejected(mutated,size);
    memcpy(mutated,original,size);mutated[56+34]=0;rejected(mutated,size);
    memcpy(mutated,original,size);mutated[56+34]=0xc0;rejected(mutated,size);
    memcpy(mutated,original,size);memset(mutated+56+20,0xff,4);rejected(mutated,size);
    size=load(argv[1],"friends.bin",original);check(av_ladder_decode(original,size,&out),"Java friends rejected");
    check(out.population==350 && out.count==3 && out.flags==4 && out.from==0 && out.rows[0].rank==1 && out.rows[1].rank==200 && out.rows[2].rank==350,"friends reranked or scope changed");
    /* Duplicate platform identities and unsorted ranks cannot reach a ticket. */
    i=56+34+out.rows[0].name_bytes;memcpy(mutated,original,size);memcpy(mutated+i,mutated+56,8);rejected(mutated,size);
    memcpy(mutated,original,size);memcpy(mutated+i+8,mutated+56+8,4);rejected(mutated,size);
    size=load(argv[1],"empty.bin",original);check(av_ladder_decode(original,size,&out),"Java empty page rejected");
    check(size==56 && out.count==0 && out.population==350 && out.from==351,"empty page invented rows");
    size=load(argv[1],"zero.bin",original);check(av_ladder_decode(original,size,&out),"Java empty season rejected");
    check(size==56 && out.count==0 && out.population==0 && out.own_rank==0 && out.own_league==9,"empty season invented a rank or population");
    for(n=0;n<3;n++) {
        size=load(argv[1],n==0?"career-current.bin":n==1?"career-archived.bin":"career-zero.bin",original);
        check(av_ladder_decode(original,size,&out) && out.version==2,"Java version two rejected");
        if(n<2) {
            check(out.rows[0].career_games==10 && out.rows[0].career_wins==7 && out.rows[0].favourite_type==4,"career/favourite values");
            for(i=0;i<size;i++) rejected(original,i);
            memcpy(mutated,original,size);memset(mutated+88,0,4);rejected(mutated,size);
            memcpy(mutated,original,size);mutated[92]=11;rejected(mutated,size);
            memcpy(mutated,original,size);mutated[96]=34;rejected(mutated,size);
            memcpy(mutated,original,size);mutated[7]='1';rejected(mutated,size);
        }else check(size==56 && !out.count,"empty v2 invented rows");
    }
    rejected(NULL,0);check(!av_ladder_decode(original,size,NULL),"null output accepted");
    for(n=0;n<20000;n++) { size_t length=n%1024;
        for(i=0;i<length;i++){random^=random<<13;random^=random>>17;random^=random<<5;mutated[i]=(uint8_t)random;}
        rejected(mutated,length);
    }
    puts("Java v1 page/friends/empty and v2 career/archive/empty packets accepted; all truncations, malformed bounds/UTF-8/identities and 20000 random packets rejected; no partial output.");
    return 0;
}
