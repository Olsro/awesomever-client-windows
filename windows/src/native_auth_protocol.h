#ifndef AV_NATIVE_AUTH_PROTOCOL_H
#define AV_NATIVE_AUTH_PROTOCOL_H
#include <stddef.h>
#include <stdint.h>
#include "native_identity.h"
enum AvAuthOperation { AV_AUTH_BOOTSTRAP,AV_AUTH_RENEW,AV_AUTH_ROTATE,AV_AUTH_RECOVER,AV_AUTH_STATUS };
#define AV_AUTH_REQUEST_CAPACITY 16385
#define AV_AUTH_RESPONSE_CAPACITY 32769
typedef struct {
    char certificate[AV_NATIVE_PEM_CAPACITY],authority[AV_NATIVE_PEM_CAPACITY];
    char fingerprint[65],player_key[44];
    int64_t expires,certificate_expires,previous_until;
    int active;
} AvAuthReply;
const char *av_auth_path(enum AvAuthOperation operation);
int av_auth_request(enum AvAuthOperation operation,const unsigned char *ticket,size_t ticket_size,
    const char *csr,const char *player_key,const char *fingerprint,
    char output[AV_AUTH_REQUEST_CAPACITY],size_t *length);
/* Bounded ASCII wire schema, not a general-purpose Markdown/JSON parser.
 * No coercions, duplicate/extra fields, embedded NULs or unknown shapes.
 * Parsing is not certificate/Steam acceptance: the caller must bind all reply
 * fields to its current session and call the identity verifier before commit. */
int av_auth_reply(enum AvAuthOperation operation,const char *json,size_t length,AvAuthReply *reply);
void av_auth_clear(void *memory,size_t length);
#endif
