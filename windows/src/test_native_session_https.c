/* Isolated fixture-only bootstrap + confirmed lease, using the actual native
 * transport and session owner together. Never receives a real Steam ticket. */
#include "native_session.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
int main(int argc,char **argv) {
    if(argc!=4)return 2;
    char authority[AV_NATIVE_PEM_CAPACITY]={0};FILE *f=fopen(argv[2],"rb");if(!f)return 3;
    size_t n=fread(authority,1,sizeof(authority)-1,f);int extra=fgetc(f);fclose(f);if(!n||extra!=EOF)return 4;
    AvAuthTransport config={argv[1],authority,argv[3]};int64_t now=(int64_t)time(NULL)*1000;
    AvNativeSession *session=av_session_new(now);if(!session||!av_auth_transport_start())return 5;
    int ok=1;unsigned char ticket[32]={1};
    for(int step=0;step<2&&ok;step++) {
        AvSessionRequest request;AvAuthReply reply;long status;
        now=(int64_t)time(NULL)*1000;ok=av_session_begin(session,now,&request)&&request.operation==(step?AV_AUTH_RENEW:AV_AUTH_BOOTSTRAP);
        if(!ok)break;
        int result=av_auth_exchange(&config,request.operation,ticket,sizeof(ticket),request.csr,request.player_key,request.fingerprint,&reply,&status);
        ok=av_session_complete(session,&request,result,status,&reply,(int64_t)time(NULL)*1000);
        av_auth_clear(&request,sizeof(request));av_auth_clear(&reply,sizeof(reply));
        if(!step)ok=ok&&!av_session_snapshot(session,(int64_t)time(NULL)*1000).admission_ready;
    }
    AvSessionSnapshot state=av_session_snapshot(session,(int64_t)time(NULL)*1000);
    ok=ok&&state.admission_ready&&state.lease_expires<state.certificate_expires&&state.generation==1;
    printf("{\"nativeSessionHttps\":%s,\"fixtureOnly\":true}\n",ok?"true":"false");
    av_session_free(session);av_auth_transport_stop();return ok?0:1;
}
