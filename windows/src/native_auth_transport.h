#ifndef AV_NATIVE_AUTH_TRANSPORT_H
#define AV_NATIVE_AUTH_TRANSPORT_H
#include "native_auth_protocol.h"
typedef struct {
    const char *origin; /* HTTPS origin only, no path/query/userinfo. */
    const char *server_authority_pem; /* Provisioned trust, never reply data. */
    const char *server_public_key_pin; /* curl sha256// SPKI pin. */
} AvAuthTransport;
enum {AV_AUTH_OK,AV_AUTH_BAD_CONFIG,AV_AUTH_NETWORK,AV_AUTH_BAD_REPLY,
      AV_AUTH_REJECTED,AV_AUTH_UNAVAILABLE};
/* Runtime initialization/shutdown must happen outside the Windows loader lock. */
int av_auth_transport_start(void);
void av_auth_transport_stop(void);
/* Static OpenSSL must release thread-local state on each finishing worker. */
void av_auth_transport_thread_stop(void);
/* Blocking worker-only operation. No redirects, proxies, files, credentials
 * in URLs, anonymous fallback or TLS verification exceptions. REJECTED means
 * this request was rejected; only the owning session policy interprets the
 * operation/status as revocation, renewal refusal or required recovery. */
int av_auth_exchange(const AvAuthTransport *config,enum AvAuthOperation operation,
    const unsigned char *ticket,size_t ticket_size,const char *csr,
    const char *player_key,const char *fingerprint,AvAuthReply *reply,long *http_status);
/* Sent with every request so the server can recognize outdated patches.
 * Windows and macOS patches number their revisions independently. */
#define AV_AUTH_CLIENT_PLATFORM "windows"
#define AV_AUTH_CLIENT_REVISION "2"
/* Same exchange. TLS validity is checked at system time + clock_offset_ms.
 * server_date_ms receives the reply's single valid HTTP Date (0 otherwise),
 * including for HTTP errors. If the only TLS failure is the validity period,
 * the request is retried once with the pin and chain still enforced. */
int av_auth_exchange_dated(const AvAuthTransport *config,enum AvAuthOperation operation,
    const unsigned char *ticket,size_t ticket_size,const char *csr,
    const char *player_key,const char *fingerprint,AvAuthReply *reply,long *http_status,
    int64_t clock_offset_ms,int64_t *server_date_ms);
/* Uncorrected wall clock, Unix milliseconds. */
int64_t av_auth_system_ms(void);
#endif
