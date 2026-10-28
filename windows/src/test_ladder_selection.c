#include "ladder_selection.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(v,m) do {if(!(v)){fprintf(stderr,"FAIL: %s (line %d)\n",m,__LINE__);exit(1);}} while(0)
static uint8_t packet[AV_LADDER_MAX_PACKET];static uint64_t ids[AV_LADDER_MAX_SELECTION];
static uint64_t own,first;static unsigned scenarios;static const uint32_t base=0x03000000;
static size_t load(const char *root,const char *name) {
    char path[4096];FILE *f;size_t length;
    CHECK(snprintf(path,sizeof(path),"%s/%s",root,name)<(int)sizeof(path),"fixture path");
    f=fopen(path,"rb");CHECK(f,"fixture missing");length=fread(packet,1,sizeof(packet),f);
    CHECK(!ferror(f)&&fgetc(f)==EOF,"fixture extent");fclose(f);return length;
}
static AvLadderSelection *start(uint32_t count) {
    size_t size=av_ladder_selection_bytes(count);AvLadderSelection *s=malloc(size);
    CHECK(s && av_ladder_selection_init(s,size,base,own,1,ids,count),"selection init");return s;
}
static void put32(uint32_t offset,uint32_t value) {
    unsigned i;for(i=0;i<4;i++) packet[offset+i]=(uint8_t)(value>>(8*i));
}
int main(int argc,char **argv) {
    AvLadderSnapshot snapshot;AvLadderRequest q;AvLadderSelection *s;size_t length;unsigned i;
    CHECK(argc==2,"supply Java fixture directory");
    length=load(argv[1],"empty-selected.bin");CHECK(av_ladder_decode(packet,length,&snapshot),"fixture invalid");
    own=snapshot.own_platform_id;first=own-200;
    for(i=0;i<400;i++) ids[i]=first+400-i;
    s=start(400);
    for(i=0;i<4;i++) {
        char file[64];CHECK(!av_ladder_selection_vector(s),"partial borrowed vector exposed");
        CHECK(av_ladder_selection_next(s,&q) && q.selected_count==100,"batch extent");
        CHECK(q.selected[0]==first+1+i*100 && q.selected[99]==first+100+i*100,"selection omitted/repeated/unsorted");
        snprintf(file,sizeof(file),"selected-batch-%u.bin",i);length=load(argv[1],file);
        CHECK(av_ladder_selection_append(s,packet,length)==(i==3?1:0),"batch append");
    }
    memset(packet,0,sizeof(packet));CHECK(s->row_count==350 && s->offset==400,"unknown friends invented or selection truncated");
    CHECK(av_ladder_selection_vector(s) && s->vector.end-s->vector.begin==1400,"final vector extent");
    for(i=0;i<350;i++) {
        const AvNativeEntry32 *e=(const AvNativeEntry32 *)((const uint8_t *)s+s->pointers[i]-base);
        CHECK(e->rank==i+1 && e->population==350,"whole-population rank ordering");
        CHECK(((uint64_t)e->platform_high<<32|e->platform_low)==first+i+1,"wrong friend identity");
        if(e->name.length>7) {
            uint32_t pointer;memcpy(&pointer,e->name.storage,4);
            const uint16_t *name=(const uint16_t *)((const uint8_t *)s+pointer-base);
            CHECK(name[0]=='N' && name[e->name.length]==0,"retained borrowed name lost after packet release");
        }
    }
    CHECK(!av_ladder_selection_next(s,&q) && av_ladder_selection_append(s,packet,56)==-2,"completed selection reused");
    free(s);scenarios++;
    for(i=0;i<101;i++) ids[i]=own;
    s=start(101);CHECK(s->selected_count==1,"duplicate inputs repeated work");
    CHECK(av_ladder_selection_next(s,&q) && q.selected_count==1 && q.selected[0]==own,"deduplicated request");
    length=load(argv[1],"selected-own.bin");CHECK(av_ladder_selection_append(s,packet,length)==1 && s->row_count==1,"deduplicated full completion");
    free(s);scenarios++;
    for(i=0;i<400;i++) ids[i]=first+i+1;
    s=start(400);length=load(argv[1],"selected-batch-0.bin");CHECK(!av_ladder_selection_append(s,packet,length),"initial partial append");
    length=load(argv[1],"selected-batch-1.bin");put32(12,351);
    CHECK(av_ladder_selection_append(s,packet,length)==-3 && !av_ladder_selection_vector(s),"population drift published");
    CHECK(av_ladder_selection_restart(s) && s->offset==0 && s->row_count==0,"retry retained old rows");
    CHECK(av_ladder_selection_next(s,&q) && q.selected[0]==first+1,"retry skipped first batch");
    free(s);scenarios++;
    for(i=0;i<3;i++) {
        s=start(400);length=load(argv[1],"selected-batch-0.bin");
        if(i==0) put32(32,201); /* First batch omits self; next batch must still agree on own standing. */
        CHECK(!av_ladder_selection_append(s,packet,length),"initial append");
        length=load(argv[1],"selected-batch-1.bin");
        if(i==1) put32(44,6);
        if(i==2) {memset(packet+48,0,8);packet[48]=1;}
        CHECK(av_ladder_selection_append(s,packet,length)==-3,"own standing or season/time drift accepted");
        free(s);scenarios++;
    }
    s=start(400);
    for(i=0;i<4;i++) {
        char file[64];snprintf(file,sizeof(file),"selected-batch-%u.bin",i);length=load(argv[1],file);
        if(i==1) put32(56+8,10); /* A different identity claiming a rank already present in batch zero. */
        CHECK(av_ladder_selection_append(s,packet,length)==(i==3?-3:0),"duplicate global rank reached final vector");
    }
    CHECK(!av_ladder_selection_vector(s) && av_ladder_selection_restart(s),"rank conflict retained a final vector");
    free(s);scenarios++;
    s=start(400);length=load(argv[1],"selected-batch-1.bin");
    CHECK(av_ladder_selection_append(s,packet,length)==-2 && !av_ladder_selection_vector(s),"out-of-order response accepted");
    free(s);scenarios++;
    s=start(400);length=load(argv[1],"selected-batch-0.bin");packet[length-1]=0;
    CHECK(av_ladder_selection_append(s,packet,length)==-2 && !av_ladder_selection_vector(s),"bad name accepted");
    free(s);scenarios++;
    for(i=0;i<AV_LADDER_MAX_SELECTION;i++) ids[i]=first+1000+i;
    s=start(AV_LADDER_MAX_SELECTION);length=load(argv[1],"empty-selected.bin");
    for(i=0;i<100;i++) CHECK(av_ladder_selection_append(s,packet,length)==(i==99?1:0),"maximum empty selection batches");
    CHECK(s->offset==10000 && s->row_count==0 && av_ladder_selection_vector(s),"maximum selection incomplete");
    CHECK(av_ladder_selection_bytes(10000)<3*1024*1024 && !av_ladder_selection_bytes(10001),"unbounded allocation");
    free(s);scenarios++;
    ids[0]=0;
    size_t bytes=av_ladder_selection_bytes(101);s=malloc(bytes);CHECK(s,"allocation");
    CHECK(!av_ladder_selection_init(s,bytes,base,own,1,ids,101),"invalid identity accepted");
    ids[0]=own;CHECK(!av_ladder_selection_init(s,bytes-1,base,own,1,ids,101),"undersized buffer accepted");
    CHECK(!av_ladder_selection_init(s,bytes,UINT32_MAX-4,own,1,ids,101),"32-bit pointer extent overflow");
    free(s);scenarios++;
    printf("{\"selectionScenarios\":%u,\"maximumSelectedIdentities\":10000,\"perBatchLimit\":100,\"nativeGameFunctionsExecuted\":false}\n",scenarios);return 0;
}
