#include "system_announcement.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
static unsigned char frame[2048];
static size_t prepare(const char *name) {
    memset(frame,0,sizeof(frame));frame[0]=4;frame[1]=2;frame[2]=6;
    memset(frame+8,0xff,8);frame[8]=0xfe;frame[24]=6;
    memcpy(frame+32,"Hello",6);size_t n=strlen(name)+1;frame[26]=(unsigned char)n;memcpy(frame+38,name,n);return 38+n;
}
int main(void) {
    size_t n=prepare("AwesomEver");CHECK(!strcmp(av_announcement_author(frame,n),"AwesomEver"));
    n=prepare("Équipe 🛠");CHECK(!strcmp(av_announcement_author(frame,n),"Équipe 🛠"));
    for(size_t i=0;i<n;i++)CHECK(!av_announcement_author(frame,i));
    CHECK(!av_announcement_author(frame,n+1));
    for(unsigned i=0;i<24;i++){if(i>=4&&i<8)continue;frame[i]^=1;CHECK(!av_announcement_author(frame,n));frame[i]^=1;}
    const char *bad[]={"","bad\nname","bad\x7fname","\xc0\xaf","\xed\xa0\x80","\xf4\x90\x80\x80","\xe2\x82","\xc2\x85"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){n=prepare(bad[i]);CHECK(!av_announcement_author(frame,n));}
    char name[130];memset(name,'a',64);name[64]=0;n=prepare(name);CHECK(av_announcement_author(frame,n));
    name[64]='a';name[65]=0;n=prepare(name);CHECK(!av_announcement_author(frame,n));
    n=prepare("Admin");frame[33]=0;CHECK(!av_announcement_author(frame,n));
    n=prepare("Admin");frame[n-1]='x';CHECK(!av_announcement_author(frame,n));
    puts("System announcement frame validation passed.");return 0;
}
