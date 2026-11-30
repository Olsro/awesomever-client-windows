/* AwesomEver module: sends those requests over HTTPS, accepting only the server named in the build configuration and its published certificate authority.
 */
#if !defined(_WIN32)&&!defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "native_auth_transport.h"
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

typedef struct {char data[AV_AUTH_RESPONSE_CAPACITY];size_t length,headers;unsigned types,json_types,dates;int bad;int64_t date;} Response;
static int equal(const char *a,size_t length,const char *b) {
    if(length!=strlen(b))return 0;
    for(size_t i=0;i<length;i++) {
        unsigned char c=(unsigned char)a[i],d=(unsigned char)b[i];
        if(c>='A'&&c<='Z')c+=(unsigned char)('a'-'A');
        if(d>='A'&&d<='Z')d+=(unsigned char)('a'-'A');
        if(c!=d)return 0;
    }
    return 1;
}
static size_t body(char *bytes,size_t size,size_t count,void *argument) {
    Response *r=argument;
    if(size&&count>(AV_AUTH_RESPONSE_CAPACITY-1)/size){r->bad=1;return 0;}
    size_t length=size*count;
    if(length>AV_AUTH_RESPONSE_CAPACITY-1-r->length){r->bad=1;return 0;}
    memcpy(r->data+r->length,bytes,length);r->length+=length;return length;
}
/* RFC 9110 IMF-fixdate only, e.g. "Wed, 28 Oct 2026 21:31:42 GMT". */
static int64_t http_date(const char *p,size_t n) {
    static const char months[]="JanFebMarAprMayJunJulAugSepOctNovDec";
    while(n&&(*p==' '||*p=='\t')){p++;n--;}
    while(n&&(p[n-1]==' '||p[n-1]=='\t'||p[n-1]=='\r'||p[n-1]=='\n'))n--;
    if(n!=29||p[3]!=','||p[4]!=' '||p[7]!=' '||p[11]!=' '||p[16]!=' '||p[19]!=':'||p[22]!=':'||p[25]!=' '||memcmp(p+26,"GMT",3))return 0;
    const int digits[]={5,6,12,13,14,15,17,18,20,21,23,24};
    for(size_t i=0;i<sizeof(digits)/sizeof(digits[0]);i++)if(p[digits[i]]<'0'||p[digits[i]]>'9')return 0;
    int month=-1;for(int i=0;i<12;i++)if(!memcmp(p+8,months+3*i,3))month=i+1;
    int64_t day=(p[5]-'0')*10+(p[6]-'0'),year=(p[12]-'0')*1000+(p[13]-'0')*100+(p[14]-'0')*10+(p[15]-'0');
    int hour=(p[17]-'0')*10+(p[18]-'0'),minute=(p[20]-'0')*10+(p[21]-'0'),second=(p[23]-'0')*10+(p[24]-'0');
    if(month<0||year<2000||day<1||day>31||hour>23||minute>59||second>60)return 0;
    /* Days from civil (proleptic Gregorian), 1970-01-01 = 0. */
    int64_t y=year-(month<=2),era=y/400,yoe=y-era*400,mp=(month+9)%12;
    int64_t doy=(153*mp+2)/5+day-1,doe=yoe*365+yoe/4-yoe/100+doy,days=era*146097+doe-719468;
    return ((days*24+hour)*60+minute)*INT64_C(60000)+second*INT64_C(1000);
}
static size_t header(char *bytes,size_t size,size_t count,void *argument) {
    Response *r=argument;
    if(size&&count>16384/size){r->bad=1;return 0;}
    size_t n=size*count,colon=0,start,end;
    if(n>16384-r->headers){r->bad=1;return 0;}r->headers+=n;
    while(colon<n&&bytes[colon]!=':')colon++;
    if(equal(bytes,colon,"Content-Type")) {
        r->types++;
        start=colon+1;while(start<n&&(bytes[start]==' '||bytes[start]=='\t'))start++;
        end=start;while(end<n&&bytes[end]!=';'&&bytes[end]!='\r'&&bytes[end]!='\n')end++;
        while(end>start&&(bytes[end-1]==' '||bytes[end-1]=='\t'))end--;
        if(equal(bytes+start,end-start,"application/json"))r->json_types++;
    } else if(colon<n&&equal(bytes,colon,"Date")) {
        r->dates++;r->date=r->dates==1?http_date(bytes+colon+1,n-colon-1):0;
    }
    return n;
}
static int valid(const AvAuthTransport *c) {
    if(!c||!c->origin||!c->server_authority_pem||!c->server_public_key_pin)return 0;
    size_t n=strlen(c->origin),a=strlen(c->server_authority_pem);const char *pin=c->server_public_key_pin;
    if(n<9||n>1000||strncmp(c->origin,"https://",8)||strpbrk(c->origin,"\r\n\t ?#@\\")||
       a<64||a>=AV_NATIVE_PEM_CAPACITY||strncmp(c->server_authority_pem,"-----BEGIN CERTIFICATE-----",27)||
       strlen(pin)!=52||strncmp(pin,"sha256//",8)||pin[51]!='=')return 0;
    for(size_t i=8;i<51;i++)if(!((pin[i]>='a'&&pin[i]<='z')||(pin[i]>='A'&&pin[i]<='Z')||
        (pin[i]>='0'&&pin[i]<='9')||pin[i]=='+'||pin[i]=='/'))return 0;
    CURLU *url=curl_url();char *path=NULL,*host=NULL;int ok=0;if(!url)return 0;
    if(curl_url_set(url,CURLUPART_URL,c->origin,0)==CURLUE_OK&&
       curl_url_get(url,CURLUPART_PATH,&path,0)==CURLUE_OK&&!strcmp(path,"/")&&
       curl_url_get(url,CURLUPART_HOST,&host,0)==CURLUE_OK&&host[0])ok=1;
    curl_free(path);curl_free(host);curl_url_cleanup(url);return ok;
}
int64_t av_auth_system_ms(void) {
#ifdef _WIN32
    FILETIME ft;ULARGE_INTEGER value;GetSystemTimeAsFileTime(&ft);
    value.LowPart=ft.dwLowDateTime;value.HighPart=ft.dwHighDateTime;
    return (int64_t)(value.QuadPart/10000)-INT64_C(11644473600000);
#else
    struct timespec now;if(clock_gettime(CLOCK_REALTIME,&now))return 0;
    return (int64_t)now.tv_sec*1000+now.tv_nsec/1000000;
#endif
}
/* A pinned key and chain stay mandatory; only the instant used for validity
 * changes. With an unknown offset a time-only failure is retried once without
 * the validity instant, solely to learn the server's Date. */
typedef struct {int64_t offset;int ignore_time;} Clock;
static CURLcode verification_clock(CURL *easy,void *ssl_context,void *argument) {
    (void)easy;const Clock *clock=argument;X509_VERIFY_PARAM *param=SSL_CTX_get0_param(ssl_context);
    if(!param)return CURLE_SSL_CERTPROBLEM;
    if(clock->ignore_time)X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_NO_CHECK_TIME);
    else X509_VERIFY_PARAM_set_time(param,(time_t)((av_auth_system_ms()+clock->offset)/1000));
    return CURLE_OK;
}
int av_auth_transport_start(void){return curl_global_init(CURL_GLOBAL_DEFAULT)==CURLE_OK;}
void av_auth_transport_thread_stop(void){OPENSSL_thread_stop();}
void av_auth_transport_stop(void){curl_global_cleanup();av_auth_transport_thread_stop();}
static int attempt(const AvAuthTransport *c,enum AvAuthOperation op,const unsigned char *ticket,
    size_t ticket_size,const char *csr,const char *key,const char *fingerprint,AvAuthReply *reply,long *http_status,
    const Clock *clock,int64_t *server_date,int *time_rejected) {
    char request[AV_AUTH_REQUEST_CAPACITY],url[1100];size_t length=0;
    Response response;CURL *easy=NULL;struct curl_slist *headers=NULL,*next;int result=AV_AUTH_BAD_CONFIG;
    long status=0,verified=0;CURLcode code;memset(&response,0,sizeof(response));memset(request,0,sizeof(request));
    *http_status=0;*server_date=0;*time_rejected=0;
    av_auth_clear(reply,sizeof(*reply));
    if(!valid(c)||!av_auth_request(op,ticket,ticket_size,csr,key,fingerprint,request,&length))goto done;
    size_t n=strlen(c->origin);if(c->origin[n-1]=='/')n--;
    memcpy(url,c->origin,n);strcpy(url+n,av_auth_path(op));
    headers=curl_slist_append(NULL,"Content-Type: application/json");if(!headers)goto done;
    next=curl_slist_append(headers,"Accept: application/json");if(!next)goto done;headers=next;
    next=curl_slist_append(headers,"Expect:");if(!next)goto done;headers=next;
    next=curl_slist_append(headers,"X-Awesomever-Client-Revision: " AV_AUTH_CLIENT_REVISION);if(!next)goto done;headers=next;
    next=curl_slist_append(headers,"X-Awesomever-Client-Platform: " AV_AUTH_CLIENT_PLATFORM);if(!next)goto done;headers=next;
    easy=curl_easy_init();if(!easy)goto done;
    struct curl_blob ca={(void *)c->server_authority_pem,strlen(c->server_authority_pem),CURL_BLOB_NOCOPY};
#define SET(option,value) do {if(curl_easy_setopt(easy,option,value)!=CURLE_OK)goto done;}while(0)
    SET(CURLOPT_URL,url);SET(CURLOPT_POST,1L);SET(CURLOPT_POSTFIELDS,request);SET(CURLOPT_POSTFIELDSIZE,(long)length);
    SET(CURLOPT_CAINFO_BLOB,&ca);SET(CURLOPT_PINNEDPUBLICKEY,c->server_public_key_pin);
    SET(CURLOPT_SSL_VERIFYPEER,1L);SET(CURLOPT_SSL_VERIFYHOST,2L);SET(CURLOPT_SSLVERSION,(long)CURL_SSLVERSION_TLSv1_2);
    SET(CURLOPT_PROTOCOLS_STR,"https");SET(CURLOPT_REDIR_PROTOCOLS_STR,"https");SET(CURLOPT_FOLLOWLOCATION,0L);
    SET(CURLOPT_PROXY,"");SET(CURLOPT_NOSIGNAL,1L);
    SET(CURLOPT_CONNECTTIMEOUT_MS,op==AV_AUTH_STATUS?3000L:5000L);
    SET(CURLOPT_TIMEOUT_MS,op==AV_AUTH_STATUS?3000L:45000L);
    SET(CURLOPT_HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);SET(CURLOPT_HTTPHEADER,headers);
    SET(CURLOPT_WRITEFUNCTION,body);SET(CURLOPT_WRITEDATA,&response);SET(CURLOPT_HEADERFUNCTION,header);SET(CURLOPT_HEADERDATA,&response);
    SET(CURLOPT_MAXFILESIZE_LARGE,(curl_off_t)(AV_AUTH_RESPONSE_CAPACITY-1));
    if(clock->offset||clock->ignore_time){SET(CURLOPT_SSL_CTX_FUNCTION,verification_clock);SET(CURLOPT_SSL_CTX_DATA,(void *)clock);}
    code=curl_easy_perform(easy);
    if(response.dates==1&&!response.bad)*server_date=response.date;
    if(code!=CURLE_OK) {
        if(code==CURLE_PEER_FAILED_VERIFICATION&&curl_easy_getinfo(easy,CURLINFO_SSL_VERIFYRESULT,&verified)==CURLE_OK&&
           (verified==X509_V_ERR_CERT_NOT_YET_VALID||verified==X509_V_ERR_CERT_HAS_EXPIRED))*time_rejected=1;
        result=response.bad||code==CURLE_FILESIZE_EXCEEDED?AV_AUTH_BAD_REPLY:AV_AUTH_NETWORK;goto done;
    }
    if(curl_easy_getinfo(easy,CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK){result=AV_AUTH_NETWORK;goto done;}
    *http_status=status;
    if(status==429||status>=500){result=AV_AUTH_UNAVAILABLE;goto done;}
    if(status>=400&&status<500){result=AV_AUTH_REJECTED;goto done;}
    if(status!=200||response.types!=1||response.json_types!=1||!av_auth_reply(op,response.data,response.length,reply)){result=AV_AUTH_BAD_REPLY;goto done;}
    result=AV_AUTH_OK;
done:
    if(easy)curl_easy_cleanup(easy);
    curl_slist_free_all(headers);av_auth_clear(request,sizeof(request));av_auth_clear(&response,sizeof(response));
    if(result!=AV_AUTH_OK)av_auth_clear(reply,sizeof(*reply));
    return result;
#undef SET
}
int av_auth_exchange_dated(const AvAuthTransport *c,enum AvAuthOperation op,const unsigned char *ticket,
    size_t ticket_size,const char *csr,const char *key,const char *fingerprint,AvAuthReply *reply,long *http_status,
    int64_t clock_offset_ms,int64_t *server_date_ms) {
    int64_t date=0;int time_rejected=0,result;Clock clock={clock_offset_ms,0};
    if(server_date_ms)*server_date_ms=0;
    if(http_status)*http_status=0;
    if(reply)av_auth_clear(reply,sizeof(*reply));
    if(!reply||!http_status)return AV_AUTH_BAD_CONFIG;
    result=attempt(c,op,ticket,ticket_size,csr,key,fingerprint,reply,http_status,&clock,&date,&time_rejected);
    if(time_rejected) {
        clock.ignore_time=1;
        result=attempt(c,op,ticket,ticket_size,csr,key,fingerprint,reply,http_status,&clock,&date,&time_rejected);
    }
    if(server_date_ms)*server_date_ms=date;
    return result;
}
int av_auth_exchange(const AvAuthTransport *c,enum AvAuthOperation op,const unsigned char *ticket,
    size_t ticket_size,const char *csr,const char *key,const char *fingerprint,AvAuthReply *reply,long *http_status) {
    return av_auth_exchange_dated(c,op,ticket,ticket_size,csr,key,fingerprint,reply,http_status,0,NULL);
}
