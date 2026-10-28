#ifndef AWESOMEVER_TLS_HANDSHAKE_H
#define AWESOMEVER_TLS_HANDSHAKE_H
/* All allocations and frees use the game's own OpenSSL ABI. No CRT FILE*
 * crosses a DLL boundary, and no active/shared SSL_CTX is rewritten. */
typedef struct {
    void *(*file_method)(void);
    void *(*bio_new)(void *);
    long (*bio_ctrl)(void *,int,long,void *);
    int (*bio_free)(void *);
    void *(*read_certificate)(void *,void **,void *,void *);
    void *(*read_private_key)(void *,void **,void *,void *);
    void (*free_certificate)(void *);
    void (*free_private_key)(void *);
    int (*use_certificate)(void *,void *);
    int (*use_private_key)(void *,void *);
} AvTlsHandshakeApi;
/* Return one only after both proven file credentials have been installed on
 * this handshake's private SSL object. Zero must abort the TLS handshake. */
int av_tls_handshake_credentials(void *ssl,const char *certificate,const char *key,
                                 const AvTlsHandshakeApi *api);
#endif
