#include "ladder_session.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static const char text[]="endpoint=https://192.0.2.10:8443\ncaFile=C:\\private\\ca.crt\npublicKeyPin=sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nplayerKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nplatformId=76561198000000001\n";
static void zero(AvLadderSession *s) {size_t i;for(i=0;i<sizeof(*s);i++) assert(!((uint8_t *)s)[i]);}
int main(void) {
    AvLadderSession s;char data[AV_SESSION_BYTES+1];size_t i;
    assert(av_ladder_session_parse(&s,(const uint8_t *)text,strlen(text)));
    assert(s.transport.own_platform_id==UINT64_C(76561198000000001)&&s.transport.player_key==s.key);
    memset(data,0,sizeof(data));strcpy(data,text);assert(av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));
    memset(data,0,sizeof(data));assert(!strcmp(s.key,"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    strcpy(data,text);strcat(data,"playerKey=A\n");assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));zero(&s);
    strcpy(data,text);strcat(data,"extra=x\n");assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));zero(&s);
    strcpy(data,text);data[10]=0;assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);data[10]='\t';assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);data[10]='\r';assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);data[10]=(char)128;assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);memcpy(data+9,"http:",5);assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);*strstr(data,"C:")='?';assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);strstr(data,"platformId=")[11]='0';assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);strstr(data,"playerKey=")[10]='!';assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);strstr(data,"publicKeyPin=")[13]='!';assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(text)));zero(&s);
    strcpy(data,text);strcat(data,"\n");assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));zero(&s);
    assert(!av_ladder_session_parse(&s,NULL,1));zero(&s);
    assert(!av_ladder_session_parse(&s,(uint8_t *)text,0));zero(&s);
    memset(data,'A',sizeof(data));assert(!av_ladder_session_parse(&s,(uint8_t *)data,sizeof(data)));zero(&s);
    for(i=0;i<strlen(text)-1;i++) {assert(!av_ladder_session_parse(&s,(uint8_t *)text,i));zero(&s);}
    strcpy(data,text);strcat(data,"clientIdentityFile=C:\\private\\identity.dpapi\n");
    assert(av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));
    assert(s.transport.client_identity_file==s.identity_file);
    assert(!strcmp(s.identity_file,"C:\\private\\identity.dpapi"));
    strcat(data,"clientIdentityFile=C:\\duplicate\n");assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));zero(&s);
    strcpy(data,text);strcat(data,"clientIdentityFile=relative.dpapi\n");assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));zero(&s);
    strcpy(data,text);strcat(data,"clientIdentityFile=\n");assert(!av_ladder_session_parse(&s,(uint8_t *)data,strlen(data)));zero(&s);
    printf("{\"passed\":true,\"scenarios\":22,\"everyTruncatedPrefixRejected\":true}\n");return 0;
}
