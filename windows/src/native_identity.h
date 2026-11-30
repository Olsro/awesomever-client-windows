#ifndef AV_NATIVE_IDENTITY_H
#define AV_NATIVE_IDENTITY_H
/* AwesomEver module (implementation in native_identity.c): creates, stores
 * and checks the player's personal client certificate and its key pair; it
 * never accepts a certificate from an unexpected authority. */
#include <stddef.h>
#include <stdint.h>

/* In-process identity core. One runtime owner serializes calls. No files,
 * subprocesses, Steam trust decisions or global OpenSSL teardown here.
 * Use only with the adapter's statically linked OpenSSL, never the game's ABI.
 * The caller obtains authority_pem through its authenticated bootstrap channel.
 * A response alone must never define the HTTPS server's trust anchor. */
typedef struct AvNativeIdentity AvNativeIdentity;
#define AV_NATIVE_PEM_CAPACITY 16384
AvNativeIdentity *av_identity_new(void);
void av_identity_free(AvNativeIdentity *identity);
int av_identity_csr(AvNativeIdentity *identity,char *output,size_t capacity);
/* Sensitive output, including its trailing NUL, must be erased after use. */
int av_identity_private_key(AvNativeIdentity *identity,char *output,size_t capacity);
int av_identity_certificate(AvNativeIdentity *identity,char *output,size_t capacity);
/* Initial issue: previous_until_ms == 0. Rotation: unchanged authority/key,
 * strictly later expiry, and server-confirmed bounded overlap. A rejected
 * stage never changes the active identity or an already prepared candidate. */
int av_identity_stage(AvNativeIdentity *identity,const char *certificate_pem,
    const char *authority_pem,const char *fingerprint,int64_t expires_ms,
    int64_t now_ms,int64_t previous_until_ms);
/* Recovery is a separate operation after fresh server-verified Steam proof.
 * It permits an expired predecessor and never invents an overlap or lease. */
int av_identity_stage_recovery(AvNativeIdentity *identity,const char *certificate_pem,
    const char *authority_pem,const char *fingerprint,int64_t expires_ms,int64_t now_ms);
int av_identity_commit(AvNativeIdentity *identity,int64_t now_ms);
void av_identity_discard(AvNativeIdentity *identity);
int av_identity_fingerprint(const AvNativeIdentity *identity,char output[65]);
int64_t av_identity_expiry(const AvNativeIdentity *identity);
#endif
