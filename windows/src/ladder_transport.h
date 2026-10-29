#ifndef AWESOMEVER_LADDER_TRANSPORT_H
#define AWESOMEVER_LADDER_TRANSPORT_H
#include "ladder_feed.h"
#define AV_LADDER_PEM_CAPACITY 16384
typedef struct {
    char certificate[AV_LADDER_PEM_CAPACITY],private_key[AV_LADDER_PEM_CAPACITY],player_key[44];
    uint64_t epoch;
} AvLadderCredentials;
/* Bounded, coherent copy from the live native authentication runtime. Zero
 * means suspended/expired/wrong account. Never blocks on network activity. */
typedef int (*AvLadderCredentialSource)(void *,uint64_t,AvLadderCredentials *);
typedef struct {
    const char *authority_pem;
    AvLadderCredentialSource credentials;
    uint64_t (*admission_epoch)(void *,uint64_t);
    void *context;
} AvLadderMemoryTransport;

/* A player's ordinary private key, supplied by the launcher/session binding.
 * Never compile a player, research or administrator credential into a binary.
 * No game allocator or Steam object crosses this interface. Network work must
 * run outside the game thread; the caller owns the bounded packet buffer.
 */
typedef struct {
    const char *endpoint, *ca_file, *public_key_pin, *player_key;
    uint64_t own_platform_id;
    /* Optional only for legacy isolated deployments. If configured, failure
     * to load this protected rotating identity refuses the request. */
    const char *client_identity_file;
    /* Exclusive with ca_file/player_key/client_identity_file. Public trust
     * is copied by the worker; credentials are obtained per HTTPS request. */
    const AvLadderMemoryTransport *memory;
} AvLadderTransport;
enum { AV_LADDER_PAGE=0, AV_LADDER_AROUND=1, AV_LADDER_SELECTED=2 };
typedef struct {
    uint32_t season, from, limit;
    unsigned kind, selected_count;
    uint64_t selected[AV_LADDER_MAX_ROWS];
} AvLadderRequest;
enum {
    AV_LADDER_OK=0, AV_LADDER_BAD_CONFIG=1, AV_LADDER_NETWORK=2,
    AV_LADDER_AUTH=3, AV_LADDER_UNAVAILABLE=4, AV_LADDER_BAD_REPLY=5
};
/* Call outside DllMain, before starting workers. */
int av_ladder_transport_start(void);
void av_ladder_transport_stop(void);
/* Windows static OpenSSL must release state on the actual worker thread. */
void av_ladder_transport_thread_stop(void);
int av_ladder_transport_config_valid(const AvLadderTransport *config);
/* Optional server clock (Unix seconds, 0 while no PC clock error is known).
 * When it answers, certificate dates are checked at server time. */
void av_ladder_transport_server_clock(int (*clock)(int64_t *seconds));
int av_ladder_request_valid(const AvLadderRequest *request);
/* Also binds a valid packet to the player, season and selection requested.
 * A stale response for another screen/account must not complete its ticket.
 */
int av_ladder_reply_matches(const uint8_t *packet, size_t length,
    uint64_t own_platform_id, const AvLadderRequest *request);
/* On every failure length is zero and the entire packet buffer is cleared.
 * Numeric status is safe for diagnostics. Never log config or request headers.
 */
int av_ladder_fetch(const AvLadderTransport *config, const AvLadderRequest *request,
    uint8_t packet[AV_LADDER_MAX_PACKET], size_t *length, long *http_status);
#endif
