#include "native_session.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
typedef struct {EVP_PKEY *key;X509 *ca;} Fixture;
static void ext(X509 *cert,int nid,const char *value) {
    X509_EXTENSION *e=X509V3_EXT_conf_nid(NULL,NULL,nid,(char *)value);assert(e&&X509_add_ext(cert,e,-1));X509_EXTENSION_free(e);
}
static void write_pem(X509 *cert,char *output) {
    BIO *bio=BIO_new(BIO_s_mem());char *data;assert(bio&&PEM_write_bio_X509(bio,cert));
    long n=BIO_get_mem_data(bio,&data);assert(n>0&&n<AV_NATIVE_PEM_CAPACITY);memcpy(output,data,(size_t)n);output[n]=0;BIO_free(bio);
}
static Fixture fixture(int64_t now) {
    Fixture f={EVP_PKEY_Q_keygen(NULL,NULL,"RSA",(size_t)2048),X509_new()};assert(f.key&&f.ca);
    assert(X509_set_version(f.ca,2)&&ASN1_INTEGER_set(X509_get_serialNumber(f.ca),1)&&X509_set_pubkey(f.ca,f.key));
    assert(ASN1_TIME_set(X509_getm_notBefore(f.ca),(time_t)(now/1000-60))&&ASN1_TIME_set(X509_getm_notAfter(f.ca),(time_t)(now/1000+86400)));
    X509_NAME *name=X509_get_subject_name(f.ca);assert(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(const unsigned char *)"Session fixture",-1,-1,0));
    assert(X509_set_issuer_name(f.ca,name));ext(f.ca,NID_basic_constraints,"critical,CA:TRUE");ext(f.ca,NID_key_usage,"critical,keyCertSign,cRLSign");
    assert(X509_sign(f.ca,f.key,EVP_sha256())>0);return f;
}
static void issue(Fixture *f,const AvSessionRequest *request,int64_t now,int64_t expires,AvAuthReply *reply) {
    BIO *bio=BIO_new_mem_buf(request->csr,-1);assert(bio);X509_REQ *csr=PEM_read_bio_X509_REQ(bio,NULL,NULL,NULL);BIO_free(bio);assert(csr);
    EVP_PKEY *key=X509_REQ_get_pubkey(csr);assert(key&&X509_REQ_verify(csr,key)==1);
    X509 *cert=X509_new();assert(cert&&X509_set_version(cert,2)&&ASN1_INTEGER_set(X509_get_serialNumber(cert),(long)request->sequence+2));
    assert(X509_set_subject_name(cert,X509_REQ_get_subject_name(csr))&&X509_set_issuer_name(cert,X509_get_subject_name(f->ca))&&X509_set_pubkey(cert,key));
    assert(ASN1_TIME_set(X509_getm_notBefore(cert),(time_t)(now/1000-30))&&ASN1_TIME_set(X509_getm_notAfter(cert),(time_t)(expires/1000)));
    ext(cert,NID_basic_constraints,"critical,CA:FALSE");ext(cert,NID_key_usage,"critical,digitalSignature,keyEncipherment");ext(cert,NID_ext_key_usage,"clientAuth");
    assert(X509_sign(cert,f->key,EVP_sha256())>0);memset(reply,0,sizeof(*reply));write_pem(cert,reply->certificate);write_pem(f->ca,reply->authority);
    unsigned char digest[32];unsigned length;assert(X509_digest(cert,EVP_sha256(),digest,&length)&&length==32);
    for(unsigned i=0;i<32;i++)sprintf(reply->fingerprint+2*i,"%02x",digest[i]);
    memset(reply->player_key,'A',43);reply->expires=expires;reply->previous_until=now+60000;
    EVP_PKEY_free(key);X509_REQ_free(csr);X509_free(cert);
}
static AvSessionRequest begin(AvNativeSession *s,int64_t now,int expected) {
    AvSessionRequest request;assert(av_session_due(s,now)==expected&&av_session_begin(s,now,&request));
    assert((int)request.operation==expected&&av_session_due(s,now)==AV_SESSION_IDLE);return request;
}
static void lease(AvNativeSession *s,int64_t now,int64_t expires) {
    AvSessionRequest request=begin(s,now,AV_AUTH_RENEW);AvAuthReply reply={0};
    strcpy(reply.fingerprint,request.fingerprint);reply.expires=expires;reply.certificate_expires=av_session_snapshot(s,now).certificate_expires;
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,now));av_auth_clear(&request,sizeof(request));
}
int main(void) {
    const int64_t t=INT64_C(1791452400000);Fixture f=fixture(t),other=fixture(t);
    AvNativeSession *s=av_session_new(t);assert(s&&!av_session_snapshot(s,t).admission_ready);
    AvSessionRequest request=begin(s,t,AV_AUTH_BOOTSTRAP);AvAuthReply reply;
    issue(&f,&request,t,t+600000,&reply);assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t));
    assert(!av_session_snapshot(s,t).admission_ready&&av_session_snapshot(s,t).lease_expires==0);
    assert(!av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t));
    lease(s,t,t+360000);assert(av_session_snapshot(s,t).admission_ready);
    char key_before[AV_NATIVE_PEM_CAPACITY],key_after[AV_NATIVE_PEM_CAPACITY],cert[AV_NATIVE_PEM_CAPACITY],player[44];
    assert(av_session_credentials(s,t,cert,key_before,player)&&!strcmp(player,"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    request=begin(s,t+15000,AV_AUTH_STATUS);AvSessionRequest old=request;
    assert(!av_session_complete(s,&request,AV_AUTH_NETWORK,403,NULL,t+15000)); /* Unauthenticated status is not a refusal. */
    assert(av_session_snapshot(s,t+15000).admission_ready&&av_session_snapshot(s,t+15000).lease_expires==t+360000);
    request=begin(s,t+30000,AV_AUTH_STATUS);memset(&reply,0,sizeof(reply));reply.active=1;
    assert(!av_session_complete(s,&old,AV_AUTH_OK,200,&reply,t+30000)&&av_session_snapshot(s,t+30000).pending);
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+30000));
    request=begin(s,t+240000,AV_AUTH_RENEW);memset(&reply,0,sizeof(reply));memset(reply.fingerprint,'f',64);
    reply.expires=t+590000;reply.certificate_expires=t+600000;
    assert(!av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+240000));
    assert(av_session_snapshot(s,t+240000).lease_expires==t+360000);
    request=begin(s,t+300000,AV_AUTH_RENEW);
    assert(!av_session_complete(s,&request,AV_AUTH_UNAVAILABLE,503,NULL,t+300000));
    assert(av_session_snapshot(s,t+359999).admission_ready&&!av_session_snapshot(s,t+360000).admission_ready);
    request=begin(s,t+361000,AV_AUTH_RECOVER);
    assert(!av_session_complete(s,&request,AV_AUTH_UNAVAILABLE,503,NULL,t+361000));
    assert(av_session_due(s,t+420999)==AV_SESSION_IDLE);
    memset(key_after,1,sizeof(key_after));assert(!av_session_credentials(s,t+420999,cert,key_after,player));
    for(size_t i=0;i<sizeof(key_after);i++)assert(!key_after[i]);
    request=begin(s,t+421000,AV_AUTH_RECOVER);issue(&f,&request,t+421000,t+1021000,&reply);reply.player_key[0]='B';
    assert(!av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+421000));
    request=begin(s,t+481000,AV_AUTH_RECOVER);issue(&other,&request,t+481000,t+1081000,&reply);
    assert(!av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+481000));
    assert(av_session_snapshot(s,t+481000).generation==1);
    request=begin(s,t+541000,AV_AUTH_RECOVER);issue(&f,&request,t+541000,t+1141000,&reply);
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+541000));
    assert(!av_session_snapshot(s,t+541000).admission_ready&&av_session_snapshot(s,t+541000).lease_expires==t+360000);
    lease(s,t+541000,t+901000);lease(s,t+781000,t+1141000);
    request=begin(s,t+1021000,AV_AUTH_ROTATE);issue(&f,&request,t+1021000,t+1621000,&reply);
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+1021000));
    assert(av_session_snapshot(s,t+1021000).lease_expires==t+1141000&&av_session_snapshot(s,t+1021000).admission_ready);
    assert(av_session_credentials(s,t+1021000,cert,key_after,player)&&!strcmp(key_before,key_after));
    lease(s,t+1021000,t+1381000);
    request=begin(s,t+1036000,AV_AUTH_STATUS);
    assert(!av_session_complete(s,&request,AV_AUTH_REJECTED,403,NULL,t+1036000));
    assert(!av_session_snapshot(s,t+1036000).admission_ready&&av_session_snapshot(s,t+1036000).requires_recovery);
    request=begin(s,t+1036000,AV_AUTH_RECOVER);
    assert(!av_session_complete(s,&request,AV_AUTH_REJECTED,403,NULL,t+1036000));
    assert(av_session_due(s,t+1095999)==AV_SESSION_IDLE&&!av_session_snapshot(s,t+1095999).admission_ready);
    /* A recovery after the old certificate expires still uses the same key. */
    request=begin(s,t+1700000,AV_AUTH_RECOVER);issue(&f,&request,t+1700000,t+2300000,&reply);
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+1700000));
    lease(s,t+1700000,t+1760000);assert(av_session_due(s,t+1700000)==AV_SESSION_IDLE);
    request=begin(s,t+1715000,AV_AUTH_STATUS);memset(&reply,0,sizeof(reply));reply.active=1;
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+1715000));
    assert(av_session_due(s,t+1729999)==AV_SESSION_IDLE&&av_session_due(s,t+1730000)==AV_AUTH_RENEW);
    assert(av_session_credentials(s,t+1715000,cert,key_after,player)&&!strcmp(key_before,key_after));
    request=begin(s,t+1730000,AV_AUTH_RENEW);
    assert(!av_session_complete(s,&request,AV_AUTH_NETWORK,0,NULL,t+1729000)); /* Backward clock. */
    assert(av_session_snapshot(s,t+1730000).lease_expires==t+1760000);
    /* A local SDK reset invalidates admission and pending work without
     * replacing the identity or pretending a server sent a refusal. */
    request=begin(s,t+1745000,AV_AUTH_STATUS);old=request;
    assert(av_session_rebind(s,t+1745000)&&!av_session_snapshot(s,t+1745000).admission_ready);
    assert(av_session_snapshot(s,t+1745000).requires_recovery&&!av_session_snapshot(s,t+1745000).pending);
    memset(&reply,0,sizeof(reply));reply.active=1;
    assert(!av_session_complete(s,&old,AV_AUTH_OK,200,&reply,t+1745000));
    request=begin(s,t+1745000,AV_AUTH_RECOVER);issue(&f,&request,t+1745000,t+2345000,&reply);
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,t+1745000));
    assert(!av_session_snapshot(s,t+1745000).admission_ready);
    lease(s,t+1745000,t+2105000);
    assert(av_session_credentials(s,t+1745000,cert,key_after,player)&&!strcmp(key_before,key_after)&&!strcmp(player,"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    av_auth_clear(key_before,sizeof(key_before));av_auth_clear(key_after,sizeof(key_after));
    av_auth_clear(&request,sizeof(request));av_auth_clear(&reply,sizeof(reply));av_session_free(s);
    /* PC one hour behind the server: the issued certificate is not yet valid
     * at local time. After the corrected clock moves forward the same reply
     * commits, and a failed attempt retries at once instead of in a minute. */
    const int64_t local=t,server=t+3600000;
    s=av_session_new(local);assert(s);
    request=begin(s,local,AV_AUTH_BOOTSTRAP);issue(&f,&request,server,server+600000,&reply);
    assert(!av_session_complete(s,&request,AV_AUTH_OK,200,&reply,local)&&av_session_due(s,local+59999)==AV_SESSION_IDLE);
    av_session_shift(s,server-local);assert(av_session_due(s,server)==AV_AUTH_BOOTSTRAP);av_session_free(s);
    s=av_session_new(local);assert(s);
    request=begin(s,local,AV_AUTH_BOOTSTRAP);issue(&f,&request,server,server+600000,&reply);
    av_session_shift(s,server-local);assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,server));
    lease(s,server,server+600000);assert(av_session_snapshot(s,server).admission_ready);
    av_session_free(s);
    /* PC one hour ahead: a backward correction keeps the request valid and
     * brings local retry deadlines back instead of delaying them by an hour. */
    s=av_session_new(server);assert(s);
    request=begin(s,server,AV_AUTH_BOOTSTRAP);av_session_shift(s,local-server);
    issue(&f,&request,local,local+600000,&reply);
    assert(av_session_complete(s,&request,AV_AUTH_OK,200,&reply,local));
    request=begin(s,local,AV_AUTH_RENEW);
    assert(!av_session_complete(s,&request,AV_AUTH_UNAVAILABLE,503,NULL,local));
    av_session_shift(s,-1000);assert(av_session_due(s,local+59000)==AV_AUTH_RENEW);
    av_auth_clear(&request,sizeof(request));av_auth_clear(&reply,sizeof(reply));av_session_free(s);
    EVP_PKEY_free(f.key);X509_free(f.ca);EVP_PKEY_free(other.key);X509_free(other.ca);
    puts("PASS native session: deadlines, outage, refusal, stale replies, rotation, expired recovery, local SDK rebind, unchanged identity and key, clock correction");return 0;
}
