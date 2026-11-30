/* AwesomEver module: keeps the certificate and key material in bounded, wiped memory buffers only; nothing here writes to disk.
 */
#include "tls_memory.h"
#include <string.h>
static int no_password(char *buffer,int size,int writing,void *argument) {
    (void)buffer;(void)size;(void)writing;(void)argument;return 0;
}
static int bounded_pem(const char *value,size_t size,const char *begin,const char *end) {
    size_t first=strlen(begin),last=strlen(end);
    if(!value||size>=AV_TLS_PEM_CAPACITY||size<first+last+2||memchr(value,0,size)||memcmp(value,begin,first))return 0;
    if(value[first]!='\n'&&value[first]!='\r')return 0;
    while(size&&(value[size-1]=='\r'||value[size-1]=='\n'))size--;
    return size>=first+last+2&&!memcmp(value+size-last,end,last);
}
static int api_valid(const AvTlsMemoryApi *a) {
    return a&&a->memory_bio&&a->free_bio&&a->read_certificate&&a->read_private_key&&
        a->free_certificate&&a->free_private_key&&a->use_certificate&&a->use_private_key;
}
int av_tls_memory_credentials(void *ssl,const char *cert,size_t cert_length,
    const char *key,size_t key_length,const AvTlsMemoryApi *a) {
    void *bio=NULL,*leaf=NULL,*private_key=NULL;int accepted=0;
    if(!ssl||!api_valid(a)||!bounded_pem(cert,cert_length,"-----BEGIN CERTIFICATE-----","-----END CERTIFICATE-----")||
       !bounded_pem(key,key_length,"-----BEGIN PRIVATE KEY-----","-----END PRIVATE KEY-----"))return 0;
    bio=a->memory_bio(cert,(int)cert_length);if(!bio)goto done;
    leaf=a->read_certificate(bio,NULL,no_password,NULL);a->free_bio(bio);bio=NULL;if(!leaf)goto done;
    bio=a->memory_bio(key,(int)key_length);if(!bio)goto done;
    private_key=a->read_private_key(bio,NULL,no_password,NULL);a->free_bio(bio);bio=NULL;if(!private_key)goto done;
    /* OpenSSL compares the private key against the installed certificate.
     * A partial installation must abort this handshake on any failure. */
    if(a->use_certificate(ssl,leaf)!=1||a->use_private_key(ssl,private_key)!=1)goto done;
    accepted=1;
done:
    if(bio)a->free_bio(bio);
    if(private_key)a->free_private_key(private_key);
    if(leaf)a->free_certificate(leaf);
    return accepted;
}
static void erase(void *value,size_t size){volatile unsigned char *p=value;while(size--)*p++=0;}
int av_tls_memory_select(void *ssl,void *argument) {
    AvTlsMemoryBinding *b=argument;char cert[AV_TLS_PEM_CAPACITY]={0},key[AV_TLS_PEM_CAPACITY]={0};int accepted=0;
    if(!ssl||!b||!b->source||!api_valid(&b->api))goto done;
    if(b->source(b->source_context,cert,key)) {
        const char *cert_end=memchr(cert,0,sizeof(cert)),*key_end=memchr(key,0,sizeof(key));
        if(cert_end&&key_end)accepted=av_tls_memory_credentials(ssl,cert,(size_t)(cert_end-cert),key,(size_t)(key_end-key),&b->api);
    }
done:
    erase(cert,sizeof(cert));erase(key,sizeof(key));return accepted;
}
