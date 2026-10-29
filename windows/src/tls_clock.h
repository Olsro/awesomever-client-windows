#ifndef AWESOMEVER_NATIVE_TLS_CLOCK_H
#define AWESOMEVER_NATIVE_TLS_CLOCK_H
#include <stdint.h>
/* Server time in Unix seconds; returns 0 while no PC clock error is known. */
typedef int (*AvTlsServerClock)(int64_t *seconds);
void av_tls_clock_install(AvTlsServerClock clock);
/* OpenSSL 1.0.2j verify callback for the owned game's own TLS. It waives only
 * "not yet valid" and "expired" (9, 10), only once a server clock is known,
 * and only for a certificate valid at that server time. Every other error,
 * and every certificate without a canonical UTC/Generalized time, stays fatal. */
int av_tls_verify_time(int ok,void *store_context);
/* Canonical UTCTime (type 23, YYMMDDHHMMSSZ) or GeneralizedTime (type 24,
 * YYYYMMDDHHMMSSZ) to Unix seconds. */
int av_tls_asn1_seconds(const unsigned char *text,int length,int type,int64_t *seconds);
#endif
