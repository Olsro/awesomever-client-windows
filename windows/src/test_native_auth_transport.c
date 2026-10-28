/* Test-only HTTPS peer, launched only by the isolated fixture harness. No
 * Steam API or production endpoints: its ticket is deliberately meaningless. */
#include "native_auth_transport.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int main(int argc,char **argv) {
    if(argc!=6&&argc!=7)return 2;
    char ca[AV_NATIVE_PEM_CAPACITY]={0},csr[AV_NATIVE_PEM_CAPACITY];
    FILE *file=fopen(argv[2],"rb");if(!file)return 3;
    size_t count=fread(ca,1,sizeof(ca)-1,file);int extra=fgetc(file);fclose(file);
    if(!count||extra!=EOF)return 4;
    AvAuthTransport config={argv[1],ca,argv[3]};AvAuthReply reply;long status=0;
    if(!av_auth_transport_start())return 5;
    AvNativeIdentity *identity=av_identity_new();if(!identity||!av_identity_csr(identity,csr,sizeof(csr)))return 6;
    unsigned char fixture_ticket[32]={1};
    enum AvAuthOperation operation=argc==7?(enum AvAuthOperation)atoi(argv[6]):AV_AUTH_BOOTSTRAP;
    const char *key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const char *fingerprint="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    int result=av_auth_exchange(&config,operation,fixture_ticket,sizeof(fixture_ticket),csr,key,fingerprint,&reply,&status);
    int valid=result==atoi(argv[4])&&status==atol(argv[5]);
    if(result==AV_AUTH_OK&&operation!=AV_AUTH_RENEW&&operation!=AV_AUTH_STATUS) {
        int64_t now=(int64_t)time(NULL)*1000;
        valid=valid&&av_identity_stage(identity,reply.certificate,reply.authority,reply.fingerprint,reply.expires,now,0)&&
            av_identity_commit(identity,now);
    } else if(result==AV_AUTH_OK) {
        valid=valid&&(operation==AV_AUTH_STATUS?reply.active:
            (!strcmp(reply.fingerprint,fingerprint)&&reply.expires<reply.certificate_expires));
    } else {
        const unsigned char *p=(const unsigned char *)&reply;
        for(size_t i=0;i<sizeof(reply);i++)if(p[i])valid=0;
    }
    printf("{\"passed\":%s,\"result\":%d,\"httpStatus\":%ld,\"fixtureOnly\":true}\n",valid?"true":"false",result,status);
    av_auth_clear(&reply,sizeof(reply));av_identity_free(identity);av_auth_transport_stop();return valid?0:1;
}
