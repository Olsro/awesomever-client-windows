/* Windows/portable transport acceptance tool. Does not load or patch the game.
 * The key is read from a private configuration file, never command-line args.
 * Output deliberately omits keys, platform identities and player names.
 */
#include "ladder_transport.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef AV_LADDER_TEST_WORKER
#include "ladder_worker.h"
#include <windows.h>
#endif

static uint8_t packet[AV_LADDER_MAX_PACKET];
static char configuration[8194];
static int number(const char *p,uint64_t *value) {
    char *end;const char *i;if (!p||!*p) return 0;
    for (i=p;*i;i++) if (*i<'0'||*i>'9') return 0;
    errno=0;*value=strtoull(p,&end,10);return errno==0&&!*end;
}
static int load(const char *path,AvLadderTransport *c) {
    FILE *f=fopen(path,"rb");size_t n;char *line,*next,*equal;unsigned seen=0;
    if (!f) return 0;
    n=fread(configuration,1,sizeof(configuration)-1,f);
    if (ferror(f)||n>=sizeof(configuration)-1||memchr(configuration,0,n)) {fclose(f);return 0;}
    fclose(f);configuration[n]=0;line=configuration;
    while (*line) {
        unsigned bit=0;next=strchr(line,'\n');if (next) *next++=0;
        n=strlen(line);if (n&&line[n-1]=='\r') line[n-1]=0;
        equal=strchr(line,'=');if (!equal||equal==line) return 0;*equal++=0;
        if (!strcmp(line,"endpoint")) {bit=1;c->endpoint=equal;}
        else if (!strcmp(line,"caFile")) {bit=2;c->ca_file=equal;}
        else if (!strcmp(line,"publicKeyPin")) {bit=4;c->public_key_pin=equal;}
        else if (!strcmp(line,"playerKey")) {bit=8;c->player_key=equal;}
        else if (!strcmp(line,"platformId")) {bit=16;if (!number(equal,&c->own_platform_id)) return 0;}
        else if (!strcmp(line,"clientIdentityFile")) {bit=32;c->client_identity_file=equal;}
        if (!bit||(seen&bit)||!*equal) return 0;
        seen|=bit;
        if (!next) break;
        line=next;
    }
    return seen==31||seen==63;
}
int main(int argc,char **argv) {
    AvLadderTransport c;AvLadderRequest q;AvLadderSnapshot s;size_t length=0;
    uint64_t value;long status=0;int result=AV_LADDER_BAD_CONFIG;
    memset(&c,0,sizeof(c));memset(&q,0,sizeof(q));q.from=1;q.limit=100;
    if (argc!=6||!load(argv[1],&c)||!number(argv[2],&value)||value>2147483647) goto failed;
    q.season=(uint32_t)value;
    if (!strcmp(argv[3],"page")) q.kind=AV_LADDER_PAGE;
    else if (!strcmp(argv[3],"around")) q.kind=AV_LADDER_AROUND;
    else if (!strcmp(argv[3],"selected")) q.kind=AV_LADDER_SELECTED;
    else goto failed;
    if (q.kind==AV_LADDER_SELECTED) {
        char *id=argv[4],*next;
        while (*id) {
            next=strchr(id,',');if (next) *next++=0;
            if (q.selected_count==100||!number(id,&value)) goto failed;
            q.selected[q.selected_count++]=value;
            if (!next) break;
            id=next;if (!*id) goto failed;
        }
    } else {
        if (!number(argv[4],&value)||value>2147483647) goto failed;
        q.from=(uint32_t)value;
    }
    if (!number(argv[5],&value)||value>100) goto failed;
    q.limit=(uint32_t)value;
#ifdef AV_LADDER_TEST_WORKER
    {
        AvLadderWorker *w=av_ladder_worker_start(&c);uint32_t id,cancelled;DWORD started;int ready=0;
        AvLadderRequest bad=q;
        if (!w) goto failed;
        bad.from=0;
        if (av_ladder_worker_submit(w,&bad)!=0) {av_ladder_worker_stop(w);goto failed;}
        id=av_ladder_worker_submit(w,&q);cancelled=av_ladder_worker_submit(w,&q);
        if (!id||!cancelled||!av_ladder_worker_cancel(w,cancelled)||
            av_ladder_worker_poll(w,cancelled,packet,&length,&status,&result)!=-1) {
            av_ladder_worker_stop(w);goto failed;
        }
        started=GetTickCount();
        while (!ready && GetTickCount()-started<15000) {
            ready=av_ladder_worker_poll(w,id,packet,&length,&status,&result);
            if (!ready) Sleep(10);
        }
        if (ready==1) {
            uint8_t cleared[AV_LADDER_MAX_PACKET];size_t n=1;long code=1;int error=0;unsigned i;
            memset(cleared,0xa5,sizeof(cleared));
            if (av_ladder_worker_poll(w,id,cleared,&n,&code,&error)!=-1||n||code) ready=-1;
            for (i=0;i<sizeof(cleared);i++) if (cleared[i]) ready=-1;
        }
        if (ready!=1) result=AV_LADDER_UNAVAILABLE;
#ifdef AV_LADDER_TEST_ROTATION
        if(result==AV_LADDER_OK) {
            puts("{\"firstReadComplete\":true}");fflush(stdout);
            /* Test-only barrier: the caller atomically rotates the encrypted
             * identity before allowing the same worker's next request. */
            if(getchar()!='R') result=AV_LADDER_UNAVAILABLE;
            else {
                id=av_ladder_worker_submit(w,&q);ready=0;started=GetTickCount();
                while(id&&!ready&&GetTickCount()-started<15000) {
                    ready=av_ladder_worker_poll(w,id,packet,&length,&status,&result);
                    if(!ready)Sleep(10);
                }
                if(ready!=1)result=AV_LADDER_UNAVAILABLE;
            }
        }
#endif
        if (!av_ladder_worker_stop(w)) result=AV_LADDER_UNAVAILABLE;
    }
#else
    if (!av_ladder_transport_start()) goto failed;
    result=av_ladder_fetch(&c,&q,packet,&length,&status);av_ladder_transport_stop();
#endif
    memset(configuration,0,sizeof(configuration));
    if (result!=AV_LADDER_OK) goto failed;
    if (!av_ladder_decode(packet,length,&s)) {result=AV_LADDER_BAD_REPLY;goto failed;}
    printf("{\"fetched\":true,\"httpStatus\":%ld,\"season\":%u,\"population\":%u,\"entries\":%u,\"ownRank\":%u,\"ownLeague\":%u,\"flags\":%u,\"bytes\":%lu}\n",
        status,s.season,s.population,s.count,s.own_rank,s.own_league,s.flags,(unsigned long)length);
    memset(packet,0,sizeof(packet));return 0;
failed:
    memset(configuration,0,sizeof(configuration));memset(packet,0,sizeof(packet));
    printf("{\"fetched\":false,\"error\":%d,\"httpStatus\":%ld}\n",result,status);return 1;
}
