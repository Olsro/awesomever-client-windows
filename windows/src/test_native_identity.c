/* Real RSA/CSR/X.509 checks against a disposable local authority. No Steam
 * identities, network, files or production credentials are used. */
#include "native_identity.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
static const time_t now=1791452400;
static void extension(X509 *cert,X509 *issuer,int nid,const char *value) {
    X509V3_CTX context;X509V3_set_ctx(&context,issuer,cert,NULL,NULL,0);
    X509_EXTENSION *ext=X509V3_EXT_conf_nid(NULL,&context,nid,(char *)value);
    assert(ext&&X509_add_ext(cert,ext,-1));X509_EXTENSION_free(ext);
}
static X509 *certificate(EVP_PKEY *key,EVP_PKEY *signer,X509 *issuer,int duration,
    int future,int ca,const char *usage) {
    static long serial=1;X509 *cert=X509_new();assert(cert);
    assert(X509_set_version(cert,2)&&ASN1_INTEGER_set(X509_get_serialNumber(cert),serial++));
    assert(X509_set_pubkey(cert,key));
    assert(ASN1_TIME_set(X509_getm_notBefore(cert),now+(future?3600:-30)));
    assert(ASN1_TIME_set(X509_getm_notAfter(cert),now+duration));
    X509_NAME *name=X509_get_subject_name(cert);
    assert(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(const unsigned char *)(ca?"Test CA":"awesomever-test"),-1,-1,0));
    assert(X509_set_issuer_name(cert,issuer?X509_get_subject_name(issuer):name));
    extension(cert,issuer?issuer:cert,NID_basic_constraints,ca?"critical,CA:TRUE":"critical,CA:FALSE");
    extension(cert,issuer?issuer:cert,NID_key_usage,ca?"critical,keyCertSign,cRLSign":"critical,digitalSignature,keyEncipherment");
    if(usage)extension(cert,issuer?issuer:cert,NID_ext_key_usage,usage);
    assert(X509_sign(cert,signer,EVP_sha256())>0);return cert;
}
static void pem(X509 *cert,char output[AV_NATIVE_PEM_CAPACITY]) {
    BIO *bio=BIO_new(BIO_s_mem());char *data;assert(bio&&PEM_write_bio_X509(bio,cert));
    long n=BIO_get_mem_data(bio,&data);assert(n>0&&n<AV_NATIVE_PEM_CAPACITY);
    memcpy(output,data,(size_t)n);output[n]=0;BIO_free(bio);
}
static void hash(X509 *cert,char output[65]) {
    unsigned char bytes[32];unsigned length;assert(X509_digest(cert,EVP_sha256(),bytes,&length)&&length==32);
    for(int i=0;i<32;i++)sprintf(output+2*i,"%02x",bytes[i]);
}
static int stage(AvNativeIdentity *id,X509 *leaf,X509 *ca,int duration,int overlap) {
    char leaf_pem[AV_NATIVE_PEM_CAPACITY],ca_pem[AV_NATIVE_PEM_CAPACITY],fingerprint[65];
    pem(leaf,leaf_pem);pem(ca,ca_pem);hash(leaf,fingerprint);
    return av_identity_stage(id,leaf_pem,ca_pem,fingerprint,((int64_t)now+duration)*1000,
        (int64_t)now*1000,overlap?((int64_t)now+overlap)*1000:0);
}
int main(void) {
    AvNativeIdentity *id=av_identity_new();assert(id);
    char csr_pem[AV_NATIVE_PEM_CAPACITY],key_before[AV_NATIVE_PEM_CAPACITY],key_after[AV_NATIVE_PEM_CAPACITY];
    char active[65],expected[65],small[4]={1,2,3,4};
    assert(!av_identity_private_key(id,small,sizeof(small))&&!memcmp(small,"\0\0\0\0",4));
    assert(av_identity_csr(id,csr_pem,sizeof(csr_pem)));
    BIO *bio=BIO_new_mem_buf(csr_pem,-1);X509_REQ *csr=PEM_read_bio_X509_REQ(bio,NULL,NULL,NULL);BIO_free(bio);
    assert(csr);EVP_PKEY *public_key=X509_REQ_get_pubkey(csr);assert(public_key&&X509_REQ_verify(csr,public_key)==1);
    assert(EVP_PKEY_bits(public_key)==2048&&av_identity_private_key(id,key_before,sizeof(key_before)));
    EVP_PKEY *ca_key=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048);
    EVP_PKEY *wrong_key=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048);assert(ca_key&&wrong_key);
    X509 *ca=certificate(ca_key,ca_key,NULL,864000,0,1,NULL);
    X509 *leaf=certificate(public_key,ca_key,ca,3600,0,0,"clientAuth");
    X509 *bad[]={certificate(wrong_key,ca_key,ca,3600,0,0,"clientAuth"),
        certificate(public_key,wrong_key,ca,3600,0,0,"clientAuth"),
        certificate(public_key,ca_key,ca,3600,0,0,"serverAuth"),
        certificate(public_key,ca_key,ca,3600,0,0,NULL),
        certificate(public_key,ca_key,ca,3600,0,1,"clientAuth"),
        certificate(public_key,ca_key,ca,7200,1,0,"clientAuth"),
        certificate(public_key,ca_key,ca,-1,0,0,"clientAuth")};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++)assert(!stage(id,bad[i],ca,i==5?7200:i==6?-1:3600,0));
    char lp[AV_NATIVE_PEM_CAPACITY],ap[AV_NATIVE_PEM_CAPACITY];pem(leaf,lp);pem(ca,ap);hash(leaf,expected);
    assert(!av_identity_stage(id,lp,ap,"0000000000000000000000000000000000000000000000000000000000000000",((int64_t)now+3600)*1000,(int64_t)now*1000,0));
    assert(!stage(id,leaf,ca,3601,0));
    strcat(lp,"untrusted trailing bytes");assert(!av_identity_stage(id,lp,ap,expected,((int64_t)now+3600)*1000,(int64_t)now*1000,0));
    assert(stage(id,leaf,ca,3600,0));assert(!av_identity_fingerprint(id,active));
    assert(!stage(id,leaf,ca,3600,0)); /* Cannot overwrite a prepared candidate. */
    assert(!av_identity_commit(id,((int64_t)now-60)*1000));
    assert(av_identity_commit(id,(int64_t)now*1000));
    assert(av_identity_fingerprint(id,active)&&!strcmp(active,expected));
    assert(av_identity_expiry(id)==((int64_t)now+3600)*1000);
    X509 *next=certificate(public_key,ca_key,ca,7200,0,0,"clientAuth");
    X509 *other_ca=certificate(wrong_key,wrong_key,NULL,864000,0,1,NULL);
    X509 *other_leaf=certificate(public_key,wrong_key,other_ca,7200,0,0,"clientAuth");
    assert(!stage(id,other_leaf,other_ca,7200,60));
    assert(!stage(id,next,ca,7200,0)&&!stage(id,next,ca,7200,126));
    assert(!stage(id,leaf,ca,3600,60));
    assert(stage(id,next,ca,7200,60));
    assert(av_identity_fingerprint(id,active)&&!strcmp(active,expected));
    av_identity_discard(id);assert(!av_identity_commit(id,(int64_t)now*1000));
    assert(stage(id,next,ca,7200,60));
    assert(!av_identity_commit(id,((int64_t)now+7200)*1000));
    assert(av_identity_commit(id,(int64_t)now*1000));hash(next,expected);
    assert(av_identity_fingerprint(id,active)&&!strcmp(active,expected));
    assert(av_identity_private_key(id,key_after,sizeof(key_after))&&!strcmp(key_before,key_after));
    assert(av_identity_certificate(id,lp,sizeof(lp)));pem(next,ap);assert(!strcmp(lp,ap));
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++)X509_free(bad[i]);
    X509_free(leaf);X509_free(next);X509_free(ca);X509_free(other_ca);X509_free(other_leaf);
    EVP_PKEY_free(ca_key);EVP_PKEY_free(wrong_key);EVP_PKEY_free(public_key);X509_REQ_free(csr);
    av_identity_free(id);OPENSSL_cleanse(key_before,sizeof(key_before));OPENSSL_cleanse(key_after,sizeof(key_after));
    puts("PASS native identity: real CSR, key binding, trust, usage, validity, staged rotation and unchanged private key");return 0;
}
