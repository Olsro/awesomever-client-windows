/* AwesomEver module: makes certificate date checks use the server's clock instead of the computer's, so a wrong PC date cannot lock you out.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "tls_clock.h"
#include <string.h>
static volatile AvTlsServerClock server_clock;
void av_tls_clock_install(AvTlsServerClock clock){server_clock=clock;}
static uint32_t word(const void *p,unsigned offset) {
    uint32_t n;memcpy(&n,(const char *)p+offset,4);return n;
}
/* Game pointers are 32-bit; the portable tests resolve synthetic ones. */
static void *pointer(uint32_t n) {
#ifdef AV_TLS_TEST_HOST
    extern void *av_tls_test_pointer(uint32_t);
    return n?av_tls_test_pointer(n):NULL;
#else
    return (void *)(uintptr_t)n;
#endif
}
static int digits(const unsigned char *s,int n,int *value) {
    *value=0;
    for(int i=0;i<n;i++){if(s[i]<'0'||s[i]>'9')return 0;*value=*value*10+(s[i]-'0');}
    return 1;
}
int av_tls_asn1_seconds(const unsigned char *text,int length,int type,int64_t *seconds) {
    int year,month,day,hour,minute,second,offset;
    if(!text||!seconds)return 0;
    if(type==23&&length==13){if(!digits(text,2,&year))return 0;year+=year<50?2000:1900;offset=2;}
    else if(type==24&&length==15){if(!digits(text,4,&year))return 0;offset=4;}
    else return 0;
    if(text[length-1]!='Z'||!digits(text+offset,2,&month)||!digits(text+offset+2,2,&day)||
       !digits(text+offset+4,2,&hour)||!digits(text+offset+6,2,&minute)||!digits(text+offset+8,2,&second))return 0;
    static const int days_in[12]={31,29,31,30,31,30,31,31,30,31,30,31};
    if(month<1||month>12||day<1||day>days_in[month-1]||hour>23||minute>59||second>59)return 0;
    if(month==2&&day==29&&(year%4||(year%100==0&&year%400)))return 0;
    /* Days from civil (proleptic Gregorian), 1970-01-01 is day 0. */
    int64_t y=year-(month<=2),era=(y>=0?y:y-399)/400,yoe=y-era*400;
    int64_t doy=(153*(month+(month>2?-3:9))+2)/5+day-1,doe=yoe*365+yoe/4-yoe/100+doy;
    *seconds=((era*146097+doe-719468)*86400)+hour*3600+minute*60+second;
    return 1;
}
/* ASN1_STRING: length +0, type +4, data +8. */
static int asn1_time(uint32_t address,int64_t *seconds) {
    const void *string=pointer(address);if(!string)return 0;
    const unsigned char *data=pointer(word(string,8));
    return data&&av_tls_asn1_seconds(data,(int)word(string,0),(int)word(string,4),seconds);
}
int av_tls_verify_time(int ok,void *store_context) {
    /* X509_STORE_CTX: error +0x64, current_cert +0x68 (owned accessors at
     * RVA 0x8ef320 and 0x8ef310). X509 -> cert_info +0 -> validity +0x10 ->
     * notBefore +0, notAfter +4. */
    AvTlsServerClock clock=server_clock;int64_t now,before,after;uint32_t error;
    if(ok)return ok;
    if(!store_context||!clock)return 0;
    error=word(store_context,0x64);
    if(error!=9&&error!=10)return 0;
    if(!clock(&now))return 0;
    const void *certificate=pointer(word(store_context,0x68));
    const void *info=certificate?pointer(word(certificate,0)):NULL;
    const void *validity=info?pointer(word(info,0x10)):NULL;
    if(!validity||!asn1_time(word(validity,0),&before)||!asn1_time(word(validity,4),&after))return 0;
    if(now<before||now>after)return 0;
    uint32_t cleared=0;memcpy((char *)store_context+0x64,&cleared,4);
    return 1;
}
