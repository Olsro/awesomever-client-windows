#include "tls_trust.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
static int fault,reads,adds,allocated,freed,bios,bios_freed;
static void *memory(const void *s,int n){if(fault==1)return NULL;bios++;return BIO_new_mem_buf(s,n);}
static int free_bio(void *p){bios_freed++;return BIO_free(p);}
static void *read_cert(void *p,void **out,AvTlsPasswordCallback cb,void *arg){
    assert(!out&&cb&&!arg&&!cb(NULL,0,0,NULL));reads++;
    if(fault==2||(fault==3&&reads==2))return NULL;
    X509 *c=PEM_read_bio_X509(p,NULL,cb,arg);if(c)allocated++;return c;
}
static void free_cert(void *c){freed++;X509_free(c);}
static void *store(void *c){return fault==6?NULL:SSL_CTX_get_cert_store(c);}
static int add(void *s,void *c){adds++;if(fault==4||(fault==5&&adds==2))return 0;return X509_STORE_add_cert(s,c);}
static AvTlsTrustApi api={.memory={.memory_bio=memory,.free_bio=free_bio,.read_certificate=read_cert,.free_certificate=free_cert},.certificate_store=store,.add_certificate=add};
static void reset(int f){fault=f;reads=adds=allocated=freed=bios=bios_freed=0;}
static void balanced(void){assert(allocated==freed&&bios==bios_freed);}
static X509 *certificate(EVP_PKEY *key,int serial,const char *cn,X509 *issuer,EVP_PKEY *signer) {
    X509 *c=X509_new();assert(c&&X509_set_version(c,2)&&X509_set_pubkey(c,key)&&ASN1_INTEGER_set(X509_get_serialNumber(c),serial));
    assert(X509_gmtime_adj(X509_getm_notBefore(c),-60)&&X509_gmtime_adj(X509_getm_notAfter(c),3600));
    X509_NAME *name=X509_get_subject_name(c);
    assert(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(const unsigned char *)cn,-1,-1,0)&&X509_set_issuer_name(c,issuer?X509_get_subject_name(issuer):name));
    X509_EXTENSION *e=X509V3_EXT_conf_nid(NULL,NULL,NID_basic_constraints,issuer?"critical,CA:FALSE":"critical,CA:TRUE");
    assert(e&&X509_add_ext(c,e,-1));X509_EXTENSION_free(e);
    assert(X509_sign(c,signer?signer:key,EVP_sha256()));return c;
}
static size_t pem(char *out,X509 *c){BIO *b=BIO_new(BIO_s_mem());char *p;assert(b&&PEM_write_bio_X509(b,c));long n=BIO_get_mem_data(b,&p);assert(n>0&&n<4096);memcpy(out,p,(size_t)n);BIO_free(b);return (size_t)n;}
static int verifies(SSL_CTX *ctx,X509 *c,const char *host){X509_STORE_CTX *v=X509_STORE_CTX_new();assert(v&&X509_STORE_CTX_init(v,SSL_CTX_get_cert_store(ctx),c,NULL));assert(X509_VERIFY_PARAM_set1_host(X509_STORE_CTX_get0_param(v),host,0));int ok=X509_verify_cert(v);X509_STORE_CTX_free(v);return ok==1;}
int main(void) {
    EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048),*other=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048);assert(key&&other);
    X509 *ca=certificate(key,1,"Fixture CA",NULL,NULL),*second=certificate(other,2,"Second CA",NULL,NULL);
    X509 *leaf=certificate(key,3,"server.example",ca,key),*stranger=certificate(other,4,"server.example",second,other);
    char bundle[AV_TLS_PEM_CAPACITY];size_t first=pem(bundle,ca),length=first+pem(bundle+first,second);
    AvTlsTrustBinding b={api,bundle,length};
    for(int f=0;f<=6;f++) {
        reset(f);SSL_CTX *ctx=SSL_CTX_new(TLS_client_method());assert(ctx);SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,NULL);
        assert(av_tls_trust_install(ctx,&b)==!f);balanced();
        assert(SSL_CTX_get_verify_mode(ctx)==SSL_VERIFY_PEER);
        if(!f)assert(verifies(ctx,leaf,"server.example")&&verifies(ctx,stranger,"server.example")&&!verifies(ctx,leaf,"wrong.example"));
        if(f==3)assert(adds==0); /* Never import an incomplete bundle. */
        SSL_CTX_free(ctx);
    }
    reset(0);b.length=first;SSL_CTX *ctx=SSL_CTX_new(TLS_client_method());assert(ctx);
    assert(!verifies(ctx,leaf,"server.example")&&av_tls_trust_install(ctx,&b)&&verifies(ctx,leaf,"server.example")&&!verifies(ctx,stranger,"server.example"));SSL_CTX_free(ctx);balanced();
    /* Reject non-certificate content, trailing garbage and embedded NULs.
     * OpenSSL's permissive PEM reader must not silently ignore any of these. */
    const char *invalid[]={"", " \r\n", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----"};
    for(unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);i++){reset(0);ctx=SSL_CTX_new(TLS_client_method());b.pem=invalid[i];b.length=strlen(b.pem);assert(!av_tls_trust_install(ctx,&b)&&!adds);balanced();SSL_CTX_free(ctx);}
    reset(0);ctx=SSL_CTX_new(TLS_client_method());b.pem=bundle;b.length=first+1;bundle[first]='x';assert(!av_tls_trust_install(ctx,&b)&&!adds);bundle[first]=0;assert(!av_tls_trust_install(ctx,&b)&&!adds);b.length=AV_TLS_PEM_CAPACITY;assert(!av_tls_trust_install(ctx,&b)&&!adds);balanced();SSL_CTX_free(ctx);
    X509_free(ca);X509_free(second);X509_free(leaf);X509_free(stranger);EVP_PKEY_free(key);EVP_PKEY_free(other);
    puts("PASS embedded trust: two authorities, real chain/hostname validation, untrusted rejection, strict PEM bundle, no partial parse publication, allocation/add failures and cleanup");return 0;
}
