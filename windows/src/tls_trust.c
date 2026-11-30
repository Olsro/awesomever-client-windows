/* AwesomEver module: installs the community server's certificate authority into the game's HTTPS layer, so game traffic trusts only that server.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "tls_trust.h"
#include <string.h>
static int whitespace(char c){return c==' '||c=='\t'||c=='\r'||c=='\n';}
static int no_password(char *p,int n,int w,void *a){(void)p;(void)n;(void)w;(void)a;return 0;}
int av_tls_trust_install(void *context,void *argument) {
    AvTlsTrustBinding *b=argument;void *certs[AV_TLS_TRUST_CERTIFICATES]={0};
    size_t offset=0,count=0;int ok=0;
    static const char begin[]="-----BEGIN CERTIFICATE-----",end[]="-----END CERTIFICATE-----";
    if(!context||!b||!b->pem||!b->length||b->length>=AV_TLS_PEM_CAPACITY||
       memchr(b->pem,0,b->length)||!b->api.certificate_store||!b->api.add_certificate)return 0;
    AvTlsMemoryApi *a=&b->api.memory;
    if(!a->memory_bio||!a->free_bio||!a->read_certificate||!a->free_certificate)return 0;
    void *store=b->api.certificate_store(context);if(!store)return 0;
    while(offset<b->length) {
        while(offset<b->length&&whitespace(b->pem[offset]))offset++;
        if(offset==b->length)break;
        size_t start=offset;
        if(count==AV_TLS_TRUST_CERTIFICATES||b->length-offset<sizeof(begin)||
           memcmp(b->pem+offset,begin,sizeof(begin)-1))goto done;
        offset+=sizeof(begin)-1;
        if(b->pem[offset]!='\r'&&b->pem[offset]!='\n')goto done;
        while(offset<b->length) {
            char c=b->pem[offset];
            if(c=='-')break;
            if(!whitespace(c)&&!(c>='A'&&c<='Z')&&!(c>='a'&&c<='z')&&
               !(c>='0'&&c<='9')&&c!='+'&&c!='/'&&c!='=')goto done;
            offset++;
        }
        if(b->length-offset<sizeof(end)-1||memcmp(b->pem+offset,end,sizeof(end)-1))goto done;
        offset+=sizeof(end)-1;
        if(offset<b->length&&!whitespace(b->pem[offset]))goto done;
        void *bio=a->memory_bio(b->pem+start,(int)(offset-start));if(!bio)goto done;
        void *cert=a->read_certificate(bio,NULL,no_password,NULL);a->free_bio(bio);
        if(!cert)goto done;
        certs[count++]=cert;
    }
    if(!count)goto done;
    for(size_t i=0;i<count;i++)if(b->api.add_certificate(store,certs[i])!=1)goto done;
    ok=1;
done:
    for(size_t i=0;i<count;i++)a->free_certificate(certs[i]);
    return ok;
}
