#include "tls_clock.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
/* Synthetic OpenSSL 1.0.2j objects with 32-bit pointer words, as in the game. */
static uint32_t store[32],certificate[4],info[8],validity[2],before[4],after[4];
static unsigned char before_text[32],after_text[32];
static int64_t server_now;static int server_known;
void *av_tls_test_pointer(uint32_t n) {
    switch(n){case 1:return certificate;case 2:return info;case 3:return validity;case 4:return before;
        case 5:return after;case 6:return before_text;case 7:return after_text;default:return NULL;}
}
static int server(int64_t *seconds){if(server_known)*seconds=server_now;return server_known;}
static void time_string(uint32_t *s,unsigned char *text,const char *value,int type) {
    memset(text,0,32);memcpy(text,value,strlen(value));
    s[0]=(uint32_t)strlen(value);s[1]=(uint32_t)type;s[2]=text==before_text?6:7;
}
static void setup(uint32_t error,const char *from,const char *to) {
    memset(store,0,sizeof(store));store[0x64/4]=error;store[0x68/4]=1;
    certificate[0]=2;info[0x10/4]=3;validity[0]=4;validity[1]=5;
    time_string(before,before_text,from,23);time_string(after,after_text,to,23);
}
static int64_t parse(const char *text,int type) {
    int64_t seconds=-1;assert(av_tls_asn1_seconds((const unsigned char *)text,(int)strlen(text),type,&seconds));return seconds;
}
static int refused(const char *text,int type) {
    int64_t seconds=0;return !av_tls_asn1_seconds((const unsigned char *)text,(int)strlen(text),type,&seconds);
}
int main(void) {
    int scenarios=0;
    /* Reference instants (Unix seconds), both encodings and the 1950 pivot. */
    assert(parse("261029093915Z",23)==1793266755);assert(parse("20261029093915Z",24)==1793266755);
    assert(parse("500101000000Z",23)==-631152000);assert(parse("20500101000000Z",24)==2524608000);
    assert(parse("240229235959Z",23)==1709251199);scenarios+=5;
    const char *bad[]={"261029093915","261029093915+0100","2610290939Z","261329093915Z","261032093915Z",
        "230229000000Z","261029243915Z","261029096015Z","26102909391aZ","261029093915.5Z"," 61029093915Z"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){assert(refused(bad[i],23));scenarios++;}
    assert(refused("20261029093915Z",23)&&refused("261029093915Z",24)&&refused("261029093915Z",22));scenarios+=3;

    /* Not yet valid on a PC one hour behind, valid at server time: waived. */
    av_tls_clock_install(server);server_known=1;server_now=1793266755+60;
    setup(9,"261029093915Z","271027000000Z");
    assert(av_tls_verify_time(0,store)==1&&store[0x64/4]==0);scenarios++;
    /* Boundaries are inclusive, as in X509_cmp_time. */
    server_now=1793266755;setup(9,"261029093915Z","271027000000Z");assert(av_tls_verify_time(0,store)==1);
    server_now=1824595200;setup(10,"261029093915Z","271027000000Z");assert(av_tls_verify_time(0,store)==1);scenarios+=2;
    /* Expired on a PC ahead, valid at server time: waived. GeneralizedTime too. */
    server_now=1800000000;setup(10,"261027000000Z","271027000000Z");
    time_string(after,after_text,"20271027000000Z",24);
    assert(av_tls_verify_time(0,store)==1&&store[0x64/4]==0);scenarios++;
    /* Invalid at server time too: still refused, error unchanged. */
    server_now=1793266755-1;setup(9,"261029093915Z","271027000000Z");
    assert(av_tls_verify_time(0,store)==0&&store[0x64/4]==9);
    server_now=1824595201;setup(10,"261029093915Z","271027000000Z");
    assert(av_tls_verify_time(0,store)==0&&store[0x64/4]==10);scenarios+=2;
    /* Any other error is never waived (signature, issuer, chain...). */
    server_now=1800000000;
    for(uint32_t error=1;error<80;error++) if(error!=9&&error!=10) {
        setup(error,"261029093915Z","271027000000Z");assert(av_tls_verify_time(0,store)==0&&store[0x64/4]==error);scenarios++;
    }
    /* Without a measured server clock, OpenSSL's result stands. */
    server_known=0;setup(9,"261029093915Z","271027000000Z");assert(av_tls_verify_time(0,store)==0&&store[0x64/4]==9);
    av_tls_clock_install(NULL);server_known=1;assert(av_tls_verify_time(0,store)==0);scenarios+=2;
    av_tls_clock_install(server);
    /* Missing objects or non-canonical times refuse instead of guessing. */
    setup(9,"261029093915Z","271027000000Z");store[0x68/4]=0;assert(av_tls_verify_time(0,store)==0);
    setup(9,"261029093915Z","271027000000Z");info[0x10/4]=0;assert(av_tls_verify_time(0,store)==0);
    setup(9,"261029093915Z","271027000000Z");validity[1]=0;assert(av_tls_verify_time(0,store)==0);
    setup(9,"2610290939Z","271027000000Z");assert(av_tls_verify_time(0,store)==0&&store[0x64/4]==9);
    setup(9,"261029093915Z","271027000000Z");after[1]=4;assert(av_tls_verify_time(0,store)==0);
    assert(av_tls_verify_time(0,NULL)==0);scenarios+=6;
    /* Successful checks pass through untouched. */
    setup(9,"261029093915Z","271027000000Z");assert(av_tls_verify_time(1,store)==1&&store[0x64/4]==9);scenarios++;
    printf("{\"passed\":true,\"scenarios\":%d,\"waivedOnlyTimeErrors\":true,\"serverClockRequired\":true}\n",scenarios);
    return 0;
}
