/* AwesomEver module: builds and checks the sign-in requests (bootstrap, renewal, rotation, recovery, status) and wipes secrets from memory as soon as they are used.
 */
#include "native_auth_protocol.h"
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

void av_auth_clear(void *memory,size_t length){if(memory)OPENSSL_cleanse(memory,length);}
const char *av_auth_path(enum AvAuthOperation op) {
    static const char *paths[]={"/api/v1/steam/bootstrap","/api/v1/steam/renew",
        "/api/v1/steam/certificate/rotate","/api/v1/steam/recover","/api/v1/steam/session/status"};
    return op>=AV_AUTH_BOOTSTRAP&&op<=AV_AUTH_STATUS?paths[op]:NULL;
}
static int token(const char *s,size_t size,int hex) {
    if(!s)return 0;
    for(size_t i=0;i<size;i++) {
        unsigned c=(unsigned char)s[i];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<=(hex?'f':'z'))||
            (!hex&&((c>='A'&&c<='Z')||c=='_'||c=='-'))))return 0;
    }
    return !s[size];
}
typedef struct {char *out;size_t n;int ok;} Writer;
static void put(Writer *w,char c) {
    if(w->n>=AV_AUTH_REQUEST_CAPACITY-1){w->ok=0;return;}
    w->out[w->n++]=c;
}
static void quoted(Writer *w,const char *text) {
    put(w,'"');
    for(size_t i=0;text&&text[i]&&i<AV_AUTH_REQUEST_CAPACITY;i++) {
        unsigned char c=(unsigned char)text[i];
        if(c=='"'||c=='\\'){put(w,'\\');put(w,(char)c);}
        else if(c=='\r'||c=='\n'||c=='\t'){put(w,'\\');put(w,c=='\r'?'r':c=='\n'?'n':'t');}
        else if(c<32||c>126){w->ok=0;break;}
        else put(w,(char)c);
    }
    put(w,'"');
}
static void field(Writer *w,const char *name,const char *value) {
    if(w->n>1)put(w,',');
    quoted(w,name);put(w,':');quoted(w,value);
}
int av_auth_request(enum AvAuthOperation op,const unsigned char *ticket,size_t size,
    const char *csr,const char *key,const char *fingerprint,char out[AV_AUTH_REQUEST_CAPACITY],size_t *length) {
    char encoded[3417];Writer w={out,0,1};int needs_ticket=op==AV_AUTH_BOOTSTRAP||op==AV_AUTH_RENEW||op==AV_AUTH_RECOVER;
    int needs_csr=op==AV_AUTH_BOOTSTRAP||op==AV_AUTH_ROTATE||op==AV_AUTH_RECOVER;
    if(length)*length=0;
    if(!out)return 0;
    av_auth_clear(out,AV_AUTH_REQUEST_CAPACITY);
    if(!length||!av_auth_path(op)||(op!=AV_AUTH_BOOTSTRAP&&!token(key,43,0))||
       ((op==AV_AUTH_RENEW||op==AV_AUTH_ROTATE||op==AV_AUTH_STATUS)&&!token(fingerprint,64,1))||
       (needs_ticket&&(!ticket||size<32||size>2560)))return 0;
    if(needs_csr) {
        size_t n=0;if(!csr)return 0;
        while(n<4096&&csr[n])n++;
        if(n<64||n==4096||strncmp(csr,"-----BEGIN CERTIFICATE REQUEST-----",35))return 0;
    }
    put(&w,'{');
    if(needs_ticket){EVP_EncodeBlock((unsigned char *)encoded,ticket,(int)size);field(&w,"ticket",encoded);}
    if(needs_csr)field(&w,"csr",csr);
    if(op!=AV_AUTH_BOOTSTRAP)field(&w,"playerKey",key);
    if(op==AV_AUTH_RENEW||op==AV_AUTH_ROTATE||op==AV_AUTH_STATUS)field(&w,"fingerprint",fingerprint);
    put(&w,'}');av_auth_clear(encoded,sizeof(encoded));
    if(!w.ok){av_auth_clear(out,AV_AUTH_REQUEST_CAPACITY);return 0;}
    *length=w.n;return 1;
}
typedef struct {const unsigned char *p,*end;} Reader;
static void space(Reader *r){while(r->p<r->end&&(*r->p==' '||*r->p=='\r'||*r->p=='\n'||*r->p=='\t'))r->p++;}
static int take(Reader *r,unsigned char c){space(r);if(r->p==r->end||*r->p!=c)return 0;r->p++;return 1;}
static int digit(unsigned char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;}
static int string(Reader *r,char *out,size_t capacity) {
    size_t n=0;if(!take(r,'"'))return 0;
    while(r->p<r->end) {
        unsigned c=*r->p++;
        if(c=='"'){out[n]=0;return 1;}
        if(c<32||c>126)return 0;
        if(c=='\\') {
            if(r->p==r->end)return 0;
            c=*r->p++;
            if(c=='n')c='\n';else if(c=='r')c='\r';else if(c=='t')c='\t';
            else if(c=='b')c='\b';else if(c=='f')c='\f';
            else if(c=='u') {
                if(r->end-r->p<4)return 0;
                c=0;for(int i=0;i<4;i++){int d=digit(*r->p++);if(d<0)return 0;c=(c<<4)|(unsigned)d;}
                if(c==0||c>127)return 0;
            } else if(c!='"'&&c!='\\'&&c!='/')return 0;
        }
        if(n+1>=capacity)return 0;
        out[n++]=(char)c;
    }
    return 0;
}
static int integer(Reader *r,int64_t *out) {
    space(r);int64_t n=0;
    if(r->p==r->end||*r->p<'1'||*r->p>'9')return 0;
    while(r->p<r->end&&*r->p>='0'&&*r->p<='9') {
        int d=*r->p++-'0';if(n>(INT64_MAX-d)/10)return 0;n=n*10+d;
    }
    *out=n;return 1;
}
int av_auth_reply(enum AvAuthOperation op,const char *json,size_t length,AvAuthReply *out) {
    unsigned seen=0,required;char name[32];Reader r={(const unsigned char *)json,(const unsigned char *)json};
    if(!out)return 0;
    av_auth_clear(out,sizeof(*out));
    if(!json||!length||length>=AV_AUTH_RESPONSE_CAPACITY||!av_auth_path(op))return 0;
    r.end=r.p+length;
    required=op==AV_AUTH_RENEW?4|16|32:op==AV_AUTH_ROTATE?1|2|4|16|64:op==AV_AUTH_STATUS?128:1|2|4|8|16;
    if(!take(&r,'{'))goto bad;
    for(unsigned fields=0;fields<8;fields++) {
        if(!string(&r,name,sizeof(name))||!take(&r,':'))goto bad;
        unsigned bit=!strcmp(name,"certificatePem")?1:!strcmp(name,"authorityPem")?2:
            !strcmp(name,"fingerprint")?4:!strcmp(name,"playerKey")?8:!strcmp(name,"expiresAt")?16:
            !strcmp(name,"certificateExpiresAt")?32:!strcmp(name,"previousAcceptedUntil")?64:!strcmp(name,"active")?128:0;
        if(!bit||!(required&bit)||(seen&bit))goto bad;
        seen|=bit;
        if(bit==1||bit==2) {if(!string(&r,bit==1?out->certificate:out->authority,AV_NATIVE_PEM_CAPACITY))goto bad;}
        else if(bit==4){if(!string(&r,out->fingerprint,sizeof(out->fingerprint))||!token(out->fingerprint,64,1))goto bad;}
        else if(bit==8){if(!string(&r,out->player_key,sizeof(out->player_key))||!token(out->player_key,43,0))goto bad;}
        else if(bit==128){space(&r);if(r.end-r.p<4||memcmp(r.p,"true",4))goto bad;r.p+=4;out->active=1;}
        else if(!integer(&r,bit==16?&out->expires:bit==32?&out->certificate_expires:&out->previous_until))goto bad;
        space(&r);
        if(r.p<r.end&&*r.p=='}') {r.p++;space(&r);if(r.p==r.end&&seen==required)return 1;goto bad;}
        if(!take(&r,','))goto bad;
    }
bad:
    av_auth_clear(out,sizeof(*out));return 0;
}
