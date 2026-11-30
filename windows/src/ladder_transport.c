/* AwesomEver module: downloads the ranking over HTTPS using the same pinned server trust as sign-in.
 */
#include "ladder_transport.h"
#include "ladder_identity.h"
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#ifdef _WIN32
#include <openssl/crypto.h>
#endif
static int (*volatile server_clock)(int64_t *);
void av_ladder_transport_server_clock(int (*clock)(int64_t *seconds)){server_clock=clock;}
static CURLcode verification_time(CURL *easy,void *ssl_context,void *argument) {
    (void)easy;X509_VERIFY_PARAM *param=SSL_CTX_get0_param(ssl_context);
    if(!param)return CURLE_SSL_CERTPROBLEM;
    X509_VERIFY_PARAM_set_time(param,*(const time_t *)argument);return CURLE_OK;
}

typedef struct {
    uint8_t *packet; size_t length, header_bytes, expected;
    unsigned lengths, types; int bad;
} Response;
static int same(const char *a,size_t n,const char *b) {
    size_t i; if (n!=strlen(b)) return 0;
    for (i=0;i<n;i++) {
        unsigned char c=(unsigned char)a[i],d=(unsigned char)b[i];
        if (c>='A'&&c<='Z') c+=(unsigned char)('a'-'A');
        if (d>='A'&&d<='Z') d+=(unsigned char)('a'-'A');
        if (c!=d) return 0;
    }
    return 1;
}
static size_t body(char *data,size_t size,size_t count,void *context) {
    Response *r=(Response *)context;size_t n;
    if (size && count>AV_LADDER_MAX_PACKET/size) return 0;
    n=size*count;
    if (r->bad || n>AV_LADDER_MAX_PACKET-r->length) return 0;
    memcpy(r->packet+r->length,data,n);r->length+=n;return n;
}
static size_t header(char *data,size_t size,size_t count,void *context) {
    Response *r=(Response *)context;size_t n,i,start,end,colon;
    if (size && count>16384/size) return 0;
    n=size*count;if (n>16384-r->header_bytes) return 0;
    r->header_bytes+=n;
    /* Never parse or retain unneeded header values. */
    for (colon=0;colon<n&&data[colon]!=':';colon++) {}
    if (colon==n) return n;
    start=colon+1;while (start<n&&(data[start]==' '||data[start]=='\t')) start++;
    end=n;while (end>start&&(data[end-1]=='\r'||data[end-1]=='\n'||data[end-1]==' '||data[end-1]=='\t')) end--;
    if (same(data,colon,"Content-Length")) {
        if (++r->lengths!=1 || end==start || end-start>5) r->bad=1;
        else {
            r->expected=0;
            for (i=start;i<end;i++) {
                if (data[i]<'0'||data[i]>'9') {r->bad=1;break;}
                r->expected=r->expected*10+(unsigned)(data[i]-'0');
            }
            if (r->expected>AV_LADDER_MAX_PACKET) r->bad=1;
        }
    } else if (same(data,colon,"Content-Type")) {
        if (++r->types!=1 || !same(data+start,end-start,"application/octet-stream")) r->bad=1;
    } else if (same(data,colon,"Transfer-Encoding") || same(data,colon,"Content-Encoding")) r->bad=1;
    return r->bad?0:n;
}
static int key_valid(const char *key) {
    unsigned i; if (!key || strlen(key)!=43) return 0;
    for (i=0;i<43;i++) if (!((key[i]>='a'&&key[i]<='z')||(key[i]>='A'&&key[i]<='Z')||
        (key[i]>='0'&&key[i]<='9')||key[i]=='_'||key[i]=='-')) return 0;
    return 1;
}
static int pin_valid(const char *pin) {
    unsigned i;if (!pin||strlen(pin)!=52||strncmp(pin,"sha256//",8)||pin[51]!='=') return 0;
    for (i=8;i<51;i++) if (!((pin[i]>='a'&&pin[i]<='z')||(pin[i]>='A'&&pin[i]<='Z')||
        (pin[i]>='0'&&pin[i]<='9')||pin[i]=='+'||pin[i]=='/')) return 0;
    return 1;
}
static int endpoint_valid(const char *endpoint) {
    CURLU *u;char *value=NULL;int ok=0;
    if (!endpoint||strlen(endpoint)>1000||strncmp(endpoint,"https://",8)||strpbrk(endpoint,"\r\n\t ?#@")) return 0;
    u=curl_url();if (!u) return 0;
    if (curl_url_set(u,CURLUPART_URL,endpoint,0)!=CURLUE_OK) goto done;
    if (curl_url_get(u,CURLUPART_PATH,&value,0)!=CURLUE_OK||strcmp(value,"/")) goto done;
    curl_free(value);value=NULL;
    if (curl_url_get(u,CURLUPART_HOST,&value,0)!=CURLUE_OK||!value[0]) goto done;
    ok=1;
done:
    curl_free(value);curl_url_cleanup(u);return ok;
}
int av_ladder_transport_start(void) {return curl_global_init(CURL_GLOBAL_DEFAULT)==CURLE_OK;}
void av_ladder_transport_thread_stop(void) {
#ifdef _WIN32
    OPENSSL_thread_stop();
#endif
}
void av_ladder_transport_stop(void) {curl_global_cleanup();av_ladder_transport_thread_stop();}
int av_ladder_transport_config_valid(const AvLadderTransport *c) {
    if(!c||!pin_valid(c->public_key_pin)||
        c->own_platform_id<UINT64_C(10000000000000000)||c->own_platform_id>=UINT64_C(100000000000000000)||!endpoint_valid(c->endpoint))return 0;
    if(c->memory)return !c->ca_file&&!c->player_key&&!c->client_identity_file&&c->memory->credentials&&c->memory->admission_epoch&&
        c->memory->authority_pem&&strlen(c->memory->authority_pem)<AV_LADDER_PEM_CAPACITY&&
        !strncmp(c->memory->authority_pem,"-----BEGIN CERTIFICATE-----",27);
    return key_valid(c->player_key)&&pin_valid(c->public_key_pin)&&
        c->own_platform_id>=UINT64_C(10000000000000000)&&c->own_platform_id<UINT64_C(100000000000000000)&&
        c->ca_file&&c->ca_file[0]&&strlen(c->ca_file)<4096&&endpoint_valid(c->endpoint)&&
        (!c->client_identity_file||(c->client_identity_file[0]&&strlen(c->client_identity_file)<4096));
}
int av_ladder_fetch(const AvLadderTransport *c,const AvLadderRequest *q,
    uint8_t packet[AV_LADDER_MAX_PACKET],size_t *length,long *http_status) {
    CURL *easy=NULL;struct curl_slist *headers=NULL,*next;Response response;
    char url[4000],authorization[70];size_t used;unsigned i;int result=AV_LADDER_BAD_CONFIG;
    CURLcode code;long status=0;
    uint8_t identity[AV_LADDER_IDENTITY_BYTES];size_t identity_size=0;struct curl_blob identity_blob;
    AvLadderCredentials credentials={0};
    if (length) *length=0;
    if (http_status) *http_status=0;
    if (!packet||!length||!http_status) return result;
    memset(packet,0,AV_LADDER_MAX_PACKET);memset(&response,0,sizeof(response));response.packet=packet;
    if (!av_ladder_request_valid(q)||!av_ladder_transport_config_valid(c)) return result;
    if(c->memory&&(!c->memory->credentials(c->memory->context,c->own_platform_id,&credentials)||
       !credentials.epoch||!memchr(credentials.player_key,0,sizeof(credentials.player_key))||!key_valid(credentials.player_key)||
       !memchr(credentials.certificate,0,sizeof(credentials.certificate))||!credentials.certificate[0]||
       !memchr(credentials.private_key,0,sizeof(credentials.private_key))||!credentials.private_key[0])){result=AV_LADDER_AUTH;goto done;}
    used=strlen(c->endpoint);
    if (used && c->endpoint[used-1]=='/') used--;
    memcpy(url,c->endpoint,used);url[used]=0;
    used+=(size_t)snprintf(url+used,sizeof(url)-used,"/api/v1/game/ladder/native?season=%u&from=%u&limit=%u&version=2",q->season,q->from,q->limit);
    if (q->kind==AV_LADDER_AROUND) used+=(size_t)snprintf(url+used,sizeof(url)-used,"&around=me");
    if (q->kind==AV_LADDER_SELECTED) {
        used+=(size_t)snprintf(url+used,sizeof(url)-used,"&steamIds=");
        for (i=0;i<q->selected_count;i++) used+=(size_t)snprintf(url+used,sizeof(url)-used,"%s%llu",i?",":"",(unsigned long long)q->selected[i]);
    }
    if (used>=sizeof(url)) goto done;
    snprintf(authorization,sizeof(authorization),"Authorization: Bearer %s",c->memory?credentials.player_key:c->player_key);
    headers=curl_slist_append(NULL,authorization);if (!headers) goto done;
    next=curl_slist_append(headers,"Accept: application/octet-stream");if (!next) goto done;headers=next;
    easy=curl_easy_init();if (!easy) goto done;
#define SET(option,value) do {if (curl_easy_setopt(easy,option,value)!=CURLE_OK) goto done;} while(0)
    struct curl_blob ca,cert,key;
    if(c->memory) {
        ca=(struct curl_blob){(void *)c->memory->authority_pem,strlen(c->memory->authority_pem),CURL_BLOB_NOCOPY};
        cert=(struct curl_blob){credentials.certificate,strlen(credentials.certificate),CURL_BLOB_NOCOPY};
        key=(struct curl_blob){credentials.private_key,strlen(credentials.private_key),CURL_BLOB_NOCOPY};
        SET(CURLOPT_CAINFO_BLOB,&ca);SET(CURLOPT_SSLCERTTYPE,"PEM");SET(CURLOPT_SSLCERT_BLOB,&cert);
        SET(CURLOPT_SSLKEYTYPE,"PEM");SET(CURLOPT_SSLKEY_BLOB,&key);
    } else if(c->client_identity_file) {
        if(!av_ladder_identity_load(c->client_identity_file,identity,&identity_size)) {result=AV_LADDER_AUTH;goto done;}
        identity_blob.data=identity;identity_blob.len=identity_size;identity_blob.flags=CURL_BLOB_NOCOPY;
        SET(CURLOPT_SSLCERTTYPE,"P12");SET(CURLOPT_SSLCERT_BLOB,&identity_blob);SET(CURLOPT_KEYPASSWD,"");
    }
    SET(CURLOPT_URL,url);if(!c->memory)SET(CURLOPT_CAINFO,c->ca_file);SET(CURLOPT_PINNEDPUBLICKEY,c->public_key_pin);
    SET(CURLOPT_SSL_VERIFYPEER,1L);SET(CURLOPT_SSL_VERIFYHOST,2L);SET(CURLOPT_SSLVERSION,(long)CURL_SSLVERSION_TLSv1_2);
    SET(CURLOPT_PROTOCOLS_STR,"https");SET(CURLOPT_REDIR_PROTOCOLS_STR,"https");SET(CURLOPT_FOLLOWLOCATION,0L);
    SET(CURLOPT_PROXY,"");SET(CURLOPT_NOSIGNAL,1L);SET(CURLOPT_CONNECTTIMEOUT_MS,3000L);SET(CURLOPT_TIMEOUT_MS,10000L);
    SET(CURLOPT_HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);SET(CURLOPT_HTTPHEADER,headers);
    SET(CURLOPT_WRITEFUNCTION,body);SET(CURLOPT_WRITEDATA,&response);SET(CURLOPT_HEADERFUNCTION,header);SET(CURLOPT_HEADERDATA,&response);
    SET(CURLOPT_MAXFILESIZE_LARGE,(curl_off_t)AV_LADDER_MAX_PACKET);
    int (*clock)(int64_t *)=server_clock;int64_t server;time_t verify_at;
    if(clock&&clock(&server)) {
        verify_at=(time_t)server;SET(CURLOPT_SSL_CTX_FUNCTION,verification_time);SET(CURLOPT_SSL_CTX_DATA,&verify_at);
    }
    code=curl_easy_perform(easy);
    if (curl_easy_getinfo(easy,CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK) status=0;
    *http_status=status;
    if (status==401||status==403) {result=AV_LADDER_AUTH;goto done;}
    if (status==404||status==503) {result=AV_LADDER_UNAVAILABLE;goto done;}
    if (code!=CURLE_OK) {result=response.bad?AV_LADDER_BAD_REPLY:AV_LADDER_NETWORK;goto done;}
    if (status!=200||response.bad||response.lengths!=1||response.types!=1||response.length!=response.expected||response.length<8||memcmp(packet,"AVLDR002",8)||
        !av_ladder_reply_matches(packet,response.length,c->own_platform_id,q)) {result=AV_LADDER_BAD_REPLY;goto done;}
    if(c->memory&&c->memory->admission_epoch(c->memory->context,c->own_platform_id)!=credentials.epoch) {
        result=AV_LADDER_AUTH;goto done;
    }
    *length=response.length;result=AV_LADDER_OK;
done:
    if (easy) curl_easy_cleanup(easy);
    av_ladder_identity_clear(identity,sizeof(identity));
    av_ladder_identity_clear((uint8_t *)&credentials,sizeof(credentials));
    curl_slist_free_all(headers);
    av_ladder_identity_clear((uint8_t *)authorization,sizeof(authorization));
    if (result!=AV_LADDER_OK) memset(packet,0,AV_LADDER_MAX_PACKET);
    return result;
#undef SET
}
