/* HTTP Date parsing used to correct a wrong PC clock. No network. */
#include "native_auth_transport.c"
#include <assert.h>
#include <stdio.h>
static int64_t parse(const char *text){return http_date(text,strlen(text));}
int main(void) {
    assert(parse(" Thu, 01 Jan 1970 00:00:00 GMT\r\n")==0); /* Epoch is rejected as an invalid server date. */
    assert(parse("Sat, 01 Jan 2000 00:00:00 GMT")==INT64_C(946684800000));
    assert(parse(" Wed, 28 Oct 2026 21:31:42 GMT\r\n")==INT64_C(1793223102000));
    assert(parse("Tue, 29 Feb 2028 12:00:00 GMT")==INT64_C(1835438400000));
    assert(parse("Fri, 31 Dec 2100 23:59:59 GMT")==INT64_C(4133980799000));
    const char *invalid[]={"","Wed, 28 Oct 2026 21:31:42 UTC","Wed, 28 Okt 2026 21:31:42 GMT","Wed, 28 Oct 2026 24:31:42 GMT",
        "Wed, 28 Oct 1999 21:31:42 GMT","Wed, 2a Oct 2026 21:31:42 GMT","Wednesday, 28-Oct-26 21:31:42 GMT","Wed Oct 28 21:31:42 2026",
        "Wed, 28 Oct 2026 21:31:42 GMT trailing"};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++)assert(parse(invalid[i])==0);
    Response r;memset(&r,0,sizeof(r));
    char line[]="date: Wed, 28 Oct 2026 21:31:42 GMT\r\n";
    assert(header(line,1,strlen(line),&r)==strlen(line)&&r.dates==1&&r.date==INT64_C(1793223102000));
    assert(header(line,1,strlen(line),&r)==strlen(line)&&r.dates==2&&r.date==0); /* Duplicates are ambiguous. */
    int64_t now=av_auth_system_ms();assert(now>INT64_C(1700000000000));
    puts("PASS native auth date: IMF-fixdate, leap day, bounds, malformed and duplicate headers");return 0;
}
