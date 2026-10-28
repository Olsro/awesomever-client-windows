#include "native_identity.h"
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

struct AvNativeIdentity {
    EVP_PKEY *key;
    X509 *leaf,*authority,*candidate,*candidate_authority;
    int64_t expires,candidate_expires;
};

static int export_pem(BIO *bio,char *output,size_t capacity,int written) {
    char *data=NULL;long length;
    if(!output||!capacity) {BIO_free(bio);return 0;}
    OPENSSL_cleanse(output,capacity);
    length=bio?BIO_get_mem_data(bio,&data):0;
    int ok=written&&length>0&&(size_t)length<capacity;
    if(ok)memcpy(output,data,(size_t)length);
    if(data&&length>0)OPENSSL_cleanse(data,(size_t)length);
    BIO_free(bio);return ok;
}
AvNativeIdentity *av_identity_new(void) {
    AvNativeIdentity *id=OPENSSL_zalloc(sizeof(*id));
    if(!id)return NULL;
    id->key=EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048);
    if(!id->key){av_identity_free(id);return NULL;}
    return id;
}
void av_identity_discard(AvNativeIdentity *id) {
    if(!id)return;
    X509_free(id->candidate);X509_free(id->candidate_authority);
    id->candidate=id->candidate_authority=NULL;id->candidate_expires=0;
}
void av_identity_free(AvNativeIdentity *id) {
    if(!id)return;
    av_identity_discard(id);X509_free(id->leaf);X509_free(id->authority);
    EVP_PKEY_free(id->key);OPENSSL_clear_free(id,sizeof(*id));
}
int av_identity_csr(AvNativeIdentity *id,char *output,size_t capacity) {
    BIO *bio=BIO_new(BIO_s_mem());X509_REQ *req=X509_REQ_new();
    int ok=id&&bio&&req&&X509_REQ_set_version(req,0)==1&&
        X509_NAME_add_entry_by_txt(X509_REQ_get_subject_name(req),"CN",MBSTRING_ASC,
            (const unsigned char *)"awesomever-client",-1,-1,0)==1&&
        X509_REQ_set_pubkey(req,id->key)==1&&X509_REQ_sign(req,id->key,EVP_sha256())>0&&
        PEM_write_bio_X509_REQ(bio,req)==1;
    X509_REQ_free(req);return export_pem(bio,output,capacity,ok);
}
int av_identity_private_key(AvNativeIdentity *id,char *output,size_t capacity) {
    BIO *bio=BIO_new(BIO_s_mem());
    int ok=id&&bio&&PEM_write_bio_PKCS8PrivateKey(bio,id->key,NULL,NULL,0,NULL,NULL)==1;
    return export_pem(bio,output,capacity,ok);
}
int av_identity_certificate(AvNativeIdentity *id,char *output,size_t capacity) {
    BIO *bio=BIO_new(BIO_s_mem());
    int ok=id&&id->leaf&&bio&&PEM_write_bio_X509(bio,id->leaf)==1;
    return export_pem(bio,output,capacity,ok);
}
static X509 *read_certificate(const char *pem) {
    size_t n=0;if(!pem)return NULL;
    while(n<AV_NATIVE_PEM_CAPACITY&&pem[n])n++;
    if(!n||n==AV_NATIVE_PEM_CAPACITY||strncmp(pem,"-----BEGIN CERTIFICATE-----",27))return NULL;
    BIO *bio=BIO_new_mem_buf(pem,(int)n);if(!bio)return NULL;
    X509 *cert=PEM_read_bio_X509(bio,NULL,NULL,NULL);char rest[128];int count;
    while(cert&&(count=BIO_read(bio,rest,sizeof(rest)))>0)for(int i=0;i<count;i++)
        if(rest[i]!='\r'&&rest[i]!='\n'&&rest[i]!=' '&&rest[i]!='\t'){X509_free(cert);cert=NULL;break;}
    BIO_free(bio);return cert;
}
static int fingerprint(X509 *cert,char output[65]) {
    unsigned char digest[EVP_MAX_MD_SIZE];unsigned length=0;static const char hex[]="0123456789abcdef";
    memset(output,0,65);
    if(!cert||!X509_digest(cert,EVP_sha256(),digest,&length)||length!=32)return 0;
    for(unsigned i=0;i<32;i++){output[i*2]=hex[digest[i]>>4];output[i*2+1]=hex[digest[i]&15];}
    return 1;
}
static int64_t expiry(X509 *cert) {
    ASN1_TIME *epoch=ASN1_TIME_set(NULL,0);int days=0,seconds=0;
    int ok=epoch&&ASN1_TIME_diff(&days,&seconds,epoch,X509_get0_notAfter(cert));
    ASN1_TIME_free(epoch);
    return ok?((int64_t)days*86400+seconds)*1000:0;
}
static int stage(AvNativeIdentity *id,const char *pem,const char *authority_pem,
    const char *expected,int64_t expires_ms,int64_t now_ms,int64_t previous_until_ms,int recovery) {
    X509 *leaf=NULL,*authority=NULL;X509_STORE *store=NULL;X509_STORE_CTX *ctx=NULL;
    BASIC_CONSTRAINTS *basic=NULL;EXTENDED_KEY_USAGE *usage=NULL;int ok=0,client_auth=0;char actual[65];
    /* Reject invalid calendar values or a narrowing conversion on the host. */
    if(!id||id->candidate||!expected||strlen(expected)!=64||now_ms<=0||
       now_ms>INT64_C(253402300799000)||expires_ms<=now_ms||
       expires_ms>INT64_C(253402300799000)||(int64_t)(time_t)(now_ms/1000)!=now_ms/1000)return 0;
    if(id->leaf) {
        if(!recovery&&(expires_ms<=id->expires||previous_until_ms<=now_ms||
           previous_until_ms>id->expires||previous_until_ms-now_ms>125000))return 0;
    } else if(recovery||previous_until_ms!=0)return 0;
    leaf=read_certificate(pem);authority=read_certificate(authority_pem);
    if(!leaf||!authority||!fingerprint(leaf,actual)||strcmp(actual,expected)||
       expiry(leaf)!=expires_ms||expiry(authority)<expires_ms||
       (id->authority&&X509_cmp(id->authority,authority)!=0)||
       (id->leaf&&X509_cmp(id->leaf,leaf)==0)||
       EVP_PKEY_eq(id->key,X509_get0_pubkey(leaf))!=1||X509_check_ca(authority)<=0)goto done;
    basic=X509_get_ext_d2i(leaf,NID_basic_constraints,NULL,NULL);
    usage=X509_get_ext_d2i(leaf,NID_ext_key_usage,NULL,NULL);
    if(!basic||basic->ca||!usage)goto done;
    for(int i=0;i<sk_ASN1_OBJECT_num(usage);i++)
        if(OBJ_obj2nid(sk_ASN1_OBJECT_value(usage,i))==NID_client_auth)client_auth=1;
    if(!client_auth)goto done;
    store=X509_STORE_new();ctx=X509_STORE_CTX_new();
    if(!store||!ctx||!X509_STORE_add_cert(store,authority)||!X509_STORE_CTX_init(ctx,store,leaf,NULL))goto done;
    X509_VERIFY_PARAM *param=X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_time(param,(time_t)(now_ms/1000));
    X509_VERIFY_PARAM_set_auth_level(param,2);
    if(!X509_VERIFY_PARAM_set_purpose(param,X509_PURPOSE_SSL_CLIENT)||X509_verify_cert(ctx)!=1)goto done;
    id->candidate=leaf;leaf=NULL;id->candidate_authority=authority;authority=NULL;
    id->candidate_expires=expires_ms;ok=1;
done:
    BASIC_CONSTRAINTS_free(basic);EXTENDED_KEY_USAGE_free(usage);
    X509_STORE_CTX_free(ctx);X509_STORE_free(store);X509_free(leaf);X509_free(authority);return ok;
}
int av_identity_stage(AvNativeIdentity *id,const char *pem,const char *authority_pem,
    const char *expected,int64_t expires_ms,int64_t now_ms,int64_t previous_until_ms) {
    return stage(id,pem,authority_pem,expected,expires_ms,now_ms,previous_until_ms,0);
}
int av_identity_stage_recovery(AvNativeIdentity *id,const char *pem,const char *authority_pem,
    const char *expected,int64_t expires_ms,int64_t now_ms) {
    return stage(id,pem,authority_pem,expected,expires_ms,now_ms,0,1);
}
int av_identity_commit(AvNativeIdentity *id,int64_t now_ms) {
    if(!id||!id->candidate||now_ms<=0||now_ms>=id->candidate_expires)return 0;
    time_t now=(time_t)(now_ms/1000);
    if((int64_t)now!=now_ms/1000||X509_cmp_time(X509_get0_notBefore(id->candidate),&now)!=-1)return 0;
    X509_free(id->leaf);X509_free(id->authority);
    id->leaf=id->candidate;id->authority=id->candidate_authority;
    id->expires=id->candidate_expires;id->candidate=id->candidate_authority=NULL;id->candidate_expires=0;
    return 1;
}
int av_identity_fingerprint(const AvNativeIdentity *id,char output[65]) {
    if(!output)return 0;
    return fingerprint(id?id->leaf:NULL,output);
}
int64_t av_identity_expiry(const AvNativeIdentity *id){return id?id->expires:0;}
