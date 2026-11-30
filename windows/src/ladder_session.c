/* AwesomEver module: parses the ranking session settings and wipes them after use.
 */
#include "ladder_session.h"
#include <string.h>
static int field(const uint8_t *p,size_t n,const char *name,char *out,size_t capacity) {
    size_t k=strlen(name);if(n<=k || memcmp(p,name,k) || n-k>=capacity) return 0;
    memcpy(out,p+k,n-k);out[n-k]=0;return 1;
}
int av_ladder_session_parse(AvLadderSession *s,const uint8_t *data,size_t n) {
    size_t begin=0,end,i;unsigned seen=0,bit;uint64_t id=0;
    if(!s) return 0;
    memset(s,0,sizeof(*s));
    if(!data || !n || n>AV_SESSION_BYTES) return 0;
    for(i=0;i<n;i++) if(!data[i] || (data[i]<32 && data[i]!='\r' && data[i]!='\n') || data[i]>126) goto fail;
    while(begin<n) {
        end=begin;while(end<n && data[end]!='\n') end++;
        i=end;if(i>begin && data[i-1]=='\r') i--;
        if(i==begin || memchr(data+begin,'\r',i-begin)) goto fail;
        bit=0;
        if(field(data+begin,i-begin,"endpoint=",s->endpoint,sizeof(s->endpoint))) bit=1;
        else if(field(data+begin,i-begin,"caFile=",s->ca_file,sizeof(s->ca_file))) bit=2;
        else if(field(data+begin,i-begin,"publicKeyPin=",s->pin,sizeof(s->pin))) bit=4;
        else if(field(data+begin,i-begin,"playerKey=",s->key,sizeof(s->key))) bit=8;
        else if(field(data+begin,i-begin,"clientIdentityFile=",s->identity_file,sizeof(s->identity_file))) bit=32;
        else if(i-begin==28 && !memcmp(data+begin,"platformId=",11)) {
            size_t k;bit=16;id=0;
            for(k=begin+11;k<i;k++) {if(data[k]<'0'||data[k]>'9') goto fail;id=id*10+data[k]-'0';}
        }
        if(!bit || (seen&bit)) goto fail;
        seen|=bit;begin=end<n?end+1:end;
    }
    if((seen!=31&&seen!=63) || strlen(s->key)!=43 || strlen(s->pin)!=52 ||
       strncmp(s->pin,"sha256//",8) || s->pin[51]!='=' ||
       id<UINT64_C(10000000000000000) || id>=UINT64_C(100000000000000000) ||
       strncmp(s->endpoint,"https://",8) || strpbrk(s->endpoint," ?#@") ||
       !((s->ca_file[0]>='A'&&s->ca_file[0]<='Z') || (s->ca_file[0]>='a'&&s->ca_file[0]<='z')) ||
       s->ca_file[1]!=':' || s->ca_file[2]!='\\') goto fail;
    for(i=0;i<43;i++) if(!((s->key[i]>='a'&&s->key[i]<='z')||(s->key[i]>='A'&&s->key[i]<='Z')||
        (s->key[i]>='0'&&s->key[i]<='9')||s->key[i]=='_'||s->key[i]=='-')) goto fail;
    for(i=8;i<51;i++) if(!((s->pin[i]>='a'&&s->pin[i]<='z')||(s->pin[i]>='A'&&s->pin[i]<='Z')||
        (s->pin[i]>='0'&&s->pin[i]<='9')||s->pin[i]=='+'||s->pin[i]=='/')) goto fail;
    if((seen&32)&&(!((s->identity_file[0]>='A'&&s->identity_file[0]<='Z')||
        (s->identity_file[0]>='a'&&s->identity_file[0]<='z'))||s->identity_file[1]!=':'||s->identity_file[2]!='\\'))goto fail;
    s->transport=(AvLadderTransport){s->endpoint,s->ca_file,s->pin,s->key,id,(seen&32)?s->identity_file:NULL,NULL};return 1;
fail:
    /* Volatile clear also applies to optimized parser failures. */
    {volatile uint8_t *p=(volatile uint8_t *)s;for(i=0;i<sizeof(*s);i++) p[i]=0;}
    return 0;
}
