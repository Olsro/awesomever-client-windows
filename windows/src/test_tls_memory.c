#include "tls_memory.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
static int fault,bios,freed_bios,certs,keys,freed_certs,freed_keys,uses;
static void *memory(const void *p,int n){bios++;return fault==bios?NULL:BIO_new_mem_buf(p,n);}
static int bio_free(void *p){freed_bios++;return BIO_free(p);}
static void *read_cert(void *b,void **out,AvTlsPasswordCallback cb,void *arg){assert(!out&&cb&&!arg&&!cb(NULL,0,0,NULL));if(fault==3)return NULL;void *v=PEM_read_bio_X509(b,NULL,cb,arg);if(v)certs++;return v;}
static void *read_key(void *b,void **out,AvTlsPasswordCallback cb,void *arg){assert(!out&&cb&&!arg&&!cb(NULL,0,0,NULL));if(fault==4)return NULL;void *v=PEM_read_bio_PrivateKey(b,NULL,cb,arg);if(v)keys++;return v;}
static void cert_free(void *p){freed_certs++;X509_free(p);}
static void key_free(void *p){freed_keys++;EVP_PKEY_free(p);}
static int use_cert(void *s,void *c){uses++;return fault==5?0:SSL_use_certificate(s,c);}
static int use_key(void *s,void *k){uses++;return fault==6?0:SSL_use_PrivateKey(s,k);}
static AvTlsMemoryApi api={memory,bio_free,read_cert,read_key,cert_free,key_free,use_cert,use_key};
typedef struct {char certificate[AV_TLS_PEM_CAPACITY],key[AV_TLS_PEM_CAPACITY];int ready;} Source;
static int copy(void *ctx,char cert[AV_TLS_PEM_CAPACITY],char key[AV_TLS_PEM_CAPACITY]) {
    Source *s=ctx;memcpy(cert,s->certificate,AV_TLS_PEM_CAPACITY);memcpy(key,s->key,AV_TLS_PEM_CAPACITY);return s->ready;
}
static void reset(int f){fault=f;bios=freed_bios=certs=keys=freed_certs=freed_keys=uses=0;}
static void balanced(void){assert(certs==freed_certs&&keys==freed_keys&&freed_bios==bios-(fault==1||fault==2));}
static X509 *certificate(EVP_PKEY *key,int serial){X509 *c=X509_new();assert(c&&X509_set_version(c,2)&&X509_set_pubkey(c,key)&&ASN1_INTEGER_set(X509_get_serialNumber(c),serial));assert(X509_gmtime_adj(X509_getm_notBefore(c),-60)&&X509_gmtime_adj(X509_getm_notAfter(c),3600));X509_NAME *name=X509_get_subject_name(c);assert(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(unsigned char *)"Disposable TLS fixture",-1,-1,0)&&X509_set_issuer_name(c,name)&&X509_sign(c,key,EVP_sha256()));return c;}
static void pem(Source *s,X509 *cert,EVP_PKEY *key) {
    BIO *b=BIO_new(BIO_s_mem());char *bytes;assert(b&&PEM_write_bio_X509(b,cert));long n=BIO_get_mem_data(b,&bytes);assert(n>0&&n<AV_TLS_PEM_CAPACITY);memset(s,0,sizeof(*s));memcpy(s->certificate,bytes,(size_t)n);BIO_free(b);
    b=BIO_new(BIO_s_mem());assert(b&&PEM_write_bio_PrivateKey(b,key,NULL,NULL,0,NULL,NULL));n=BIO_get_mem_data(b,&bytes);assert(n>0&&n<AV_TLS_PEM_CAPACITY);memcpy(s->key,bytes,(size_t)n);OPENSSL_cleanse(bytes,(size_t)n);BIO_free(b);s->ready=1;
}
int main(void) {
    EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048),*wrong=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048);assert(key&&wrong);
    X509 *first=certificate(key,1),*second=certificate(key,2);Source source;AvTlsMemoryBinding binding={api,copy,&source};
    SSL_CTX *ctx=SSL_CTX_new(TLS_client_method());assert(ctx);SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,NULL);
    pem(&source,first,key);
    for(int f=0;f<=6;f++) {
        reset(f);SSL *ssl=SSL_new(ctx);assert(ssl);assert(av_tls_memory_select(ssl,&binding)==!f);balanced();
        if(!f)assert(X509_cmp(SSL_get_certificate(ssl),first)==0&&SSL_check_private_key(ssl));
        assert(!SSL_CTX_get0_certificate(ctx)&&SSL_get_verify_mode(ssl)==SSL_VERIFY_PEER);SSL_free(ssl);
    }
    reset(0);SSL *old=SSL_new(ctx),*next=SSL_new(ctx);assert(old&&next&&av_tls_memory_select(old,&binding));
    pem(&source,second,key);assert(av_tls_memory_select(next,&binding));
    assert(X509_cmp(SSL_get_certificate(old),first)==0&&X509_cmp(SSL_get_certificate(next),second)==0);
    source.ready=0;int count=bios;assert(!av_tls_memory_select(old,&binding)&&bios==count);source.ready=1;
    pem(&source,first,wrong);SSL *bad=SSL_new(ctx);assert(bad&&!av_tls_memory_select(bad,&binding));SSL_free(bad);
    pem(&source,first,key);size_t cert_length=strlen(source.certificate),key_length=strlen(source.key);
    assert(!av_tls_memory_credentials(old,source.certificate,AV_TLS_PEM_CAPACITY,source.key,key_length,&api));
    assert(!av_tls_memory_credentials(old,source.certificate,cert_length,source.key,key_length-10,&api));
    source.certificate[40]=0;assert(!av_tls_memory_credentials(old,source.certificate,cert_length,source.key,key_length,&api));
    memset(source.certificate,'x',sizeof(source.certificate));assert(!av_tls_memory_select(old,&binding));
    assert(!av_tls_memory_select(NULL,&binding)&&!av_tls_memory_select(old,NULL));
    balanced();SSL_free(old);SSL_free(next);SSL_CTX_free(ctx);X509_free(first);X509_free(second);EVP_PKEY_free(key);EVP_PKEY_free(wrong);OPENSSL_cleanse(&source,sizeof(source));
    puts("PASS memory TLS: actual RSA/SSL, rotated certificate per connection, immutable shared context, peer verification, source refusal, malformed input, mismatched keys and failure cleanup");return 0;
}
