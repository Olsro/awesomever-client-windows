#include "ladder_native_view.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BASE UINT32_C(0x02000000)
static void check(int value,const char *reason) {
    if(!value) { fprintf(stderr,"FAIL: %s\n",reason); exit(1); }
}
static size_t load(const char *root,const char *name,uint8_t *packet) {
    char path[4096]; size_t length; FILE *file;
    check(snprintf(path,sizeof(path),"%s/%s",root,name)<(int)sizeof(path),"path length");
    file=fopen(path,"rb"); check(file!=NULL,"missing synthetic Java fixture");
    length=fread(packet,1,AV_LADDER_MAX_PACKET+1,file);
    check(!ferror(file),"read fixture"); fclose(file); return length;
}
static void write_view(const char *directory,const char *name,const AvNativeLadderView *view) {
    char path[4096]; FILE *file;
    if(!directory) return;
    check(snprintf(path,sizeof(path),"%s/%s",directory,name)<(int)sizeof(path),"output path");
    file=fopen(path,"wb"); check(file!=NULL,"open output");
    check(fwrite(view,1,sizeof(*view),file)==sizeof(*view),"write output");
    check(!fclose(file),"close output");
}
static void rejected(const uint8_t *packet,size_t length,uint32_t base) {
    AvNativeLadderView view,zero;
    memset(&view,0xa5,sizeof(view)); memset(&zero,0,sizeof(zero));
    check(!av_ladder_native_view(packet,length,base,&view),"invalid view accepted");
    check(!memcmp(&view,&zero,sizeof(view)),"partial view escaped");
}
int main(int argc,char **argv) {
    AvNativeLadderView view; AvLadderSnapshot snapshot;
    uint8_t packet[AV_LADDER_MAX_PACKET+1],altered[AV_LADDER_MAX_PACKET+1];
    const char *output=argc==3?argv[2]:NULL; size_t length,i; unsigned n;
    const uint16_t expected[]={ 'N','a','t','i','v','e',' ','f','i','x','t','u','r','e',' ',
        0xc9,0xd83d,0xde42,' ','<','2','0','0','>',0 };
    check(argc==2 || argc==3,"supply synthetic fixture directory, optional output directory");
    length=load(argv[1],"page.bin",packet);
    check(av_ladder_native_view(packet,length,BASE,&view),"build page");
    check(av_ladder_decode(packet,length,&snapshot),"decode page");
    check(view.count==21 && view.vector.end-view.vector.begin==84,"vector extent");
    for(n=0;n<view.count;n++) {
        AvNativeEntry32 *entry=&view.entries[n]; char score[16];
        snprintf(score,sizeof(score),"%u",(unsigned)snapshot.rows[n].points);
        check(entry->rank==snapshot.rows[n].rank && entry->population==350,"rank and population");
        check(!strcmp((const char *)entry->displayed_points.storage,score),"decimal score");
        check(entry->displayed_points.capacity==15 && entry->displayed_points.length==strlen(score),"score string layout");
        check(((uint64_t)entry->platform_high<<32|entry->platform_low)==snapshot.rows[n].platform_id,"complete native identity");
        check(entry->details_begin==BASE+offsetof(AvNativeLadderView,entry_details)+n*40 &&
            entry->details_end==entry->details_begin+16 && entry->details_capacity==entry->details_end &&
            !entry->reserved,"borrowed detail vector layout");
        check(view.entry_details[n][0].key==7 && view.entry_details[n][0].value==snapshot.rows[n].wins &&
            view.entry_details[n][1].key==8 && view.entry_details[n][1].value==snapshot.rows[n].games-snapshot.rows[n].wins,
            "recovered season wins/losses include abandonments");
        check(view.entry_pointers[n]==BASE+offsetof(AvNativeLadderView,entries)+n*80,"entry pointer");
    }
    check(view.entries[10].name.length==24 && !memcmp(view.names[10],expected,sizeof(expected)),"UTF-8 to UTF-16 including surrogate pair");
    write_view(output,"page.view",&view);
    for(i=0;i<length;i++) rejected(packet,i,BASE);
    rejected(packet,length,0); rejected(packet,length,BASE+1);
    rejected(packet,length,UINT32_MAX-3); rejected(NULL,0,BASE);
    check(!av_ladder_native_view(packet,length,BASE,NULL),"null output");
    /* Exercise both sides of MSVC's 7-unit wide string SSO boundary and the
     * protocol's maximum without changing production. */
    for(n=7;n<=80;n+=(n==7?1:72)) {
        uint16_t old=snapshot.rows[0].name_bytes;
        size_t new_length=length-old+n;
        memcpy(altered,packet,90); memset(altered+90,'X',n);
        memcpy(altered+90+n,packet+90+old,length-90-old);
        altered[88]=(uint8_t)n; altered[89]=0;
        check(av_ladder_native_view(altered,new_length,BASE,&view),"SSO/maximum name");
        check(view.entries[0].name.length==n && view.names[0][n]==0,"name length and NUL");
        check(view.entries[0].name.capacity==(n==7?7:80),"SSO capacity");
        if(n==7) check(view.entries[0].name.storage[0]=='X',"inline name");
        else {
            uint32_t pointer; memcpy(&pointer,view.entries[0].name.storage,4);
            check(pointer==BASE+offsetof(AvNativeLadderView,names),"borrowed wide pointer");
        }
        write_view(output,n==7?"short.view":n==8?"boundary.view":"maximum.view",&view);
    }
    /* Forty astral characters consume the full 80 UTF-16-unit allowance. */
    {
        uint16_t old=snapshot.rows[0].name_bytes;
        const uint8_t emoji[]={0xf0,0x9f,0x99,0x82};
        memcpy(altered,packet,90);
        for(n=0;n<40;n++) memcpy(altered+90+n*4,emoji,4);
        memcpy(altered+250,packet+90+old,length-90-old);
        altered[88]=160; altered[89]=0;
        check(av_ladder_native_view(altered,length-old+160,BASE,&view),"80-unit astral name");
        check(view.entries[0].name.length==80 && view.names[0][79]==0xde42 && !view.names[0][80],"maximum surrogate sequence");
        write_view(output,"astral.view",&view);
    }
    for(n=0;n<2;n++) {
        uint32_t points=n?1000000000:0;
        memcpy(altered,packet,length);
        for(i=0;i<4;i++) altered[68+i]=(uint8_t)(points>>(8*i));
        check(av_ladder_native_view(altered,length,BASE,&view),"score bounds");
        check(!strcmp((const char *)view.entries[0].displayed_points.storage,n?"1000000000":"0"),"score zero/max");
        write_view(output,n?"score-max.view":"score-zero.view",&view);
    }
    length=load(argv[1],"friends.bin",packet);
    check(av_ladder_native_view(packet,length,BASE,&view),"friends view");
    check(view.count==3 && view.entries[0].rank==1 && view.entries[1].rank==200 && view.entries[2].rank==350,"friends global ranks");
    write_view(output,"friends.view",&view);
    length=load(argv[1],"zero.bin",packet);
    check(av_ladder_native_view(packet,length,BASE,&view),"empty season");
    check(view.count==0 && view.vector.begin==view.vector.end,"empty vector");
    write_view(output,"zero.view",&view);
    for(n=0;n<2;n++) {
        length=load(argv[1],n?"career-archived.bin":"career-current.bin",packet);
        check(av_ladder_native_view(packet,length,BASE,&view),"career v2 view");
        check(view.count==1 && view.entries[0].details_end-view.entries[0].details_begin==40,"five recovered details");
        check(view.entry_details[0][2].key==1 && view.entry_details[0][2].value==7 &&
            view.entry_details[0][3].key==2 && view.entry_details[0][3].value==3 &&
            view.entry_details[0][4].key==6 && view.entry_details[0][4].value==5,"career counters and character identity");
        write_view(output,n?"career-archived.view":"career-current.view",&view);
        for(i=0;i<length;i++) rejected(packet,i,BASE);
    }
    /* Export compiled conversion outputs to execute the original inverse,
     * including all playable character types and the unknown sentinel. */
    if(output) {
        char path[4096];FILE *file;
        check(snprintf(path,sizeof(path),"%s/favourite-map.bin",output)<(int)sizeof(path),"mapping path");
        file=fopen(path,"wb");check(file!=NULL,"mapping output");
        for(n=0;n<35;n++) {
            uint32_t type=n==34?UINT32_MAX:n,pair[2];
            memcpy(altered,packet,length);
            for(i=0;i<4;i++) altered[96+i]=(uint8_t)(type>>(8*i));
            check(av_ladder_native_view(altered,length,BASE,&view),"favourite mapping view");
            pair[0]=view.entry_details[0][4].value;pair[1]=type;
            check(fwrite(pair,1,8,file)==8,"mapping pair");
        }
        check(!fclose(file),"mapping close");
    }
    puts("Native borrowed views: population/score distinction, complete identity, Unicode, SSO, 80-unit names, friends, empty season, v2 career/season details, all favourite mappings and populated-packet truncations verified.");
    return 0;
}
