#include "native_session.h"
#include <openssl/crypto.h>
#include <string.h>

struct AvNativeSession {
    AvNativeIdentity *identity;
    char player_key[44],fingerprint[65];
    int recovery,suspended,awaiting_lease,pending;
    enum AvAuthOperation pending_operation;
    uint64_t sequence,generation;
    int64_t pending_started,lease,bootstrap_at,renew_at,rotate_at,recover_at,status_at;
};
static int valid_time(int64_t now){return now>0&&now<=INT64_C(253402300000000);}
static int64_t earlier(int64_t a,int64_t b){return a<b?a:b;}
static int64_t later(int64_t a,int64_t b){return a>b?a:b;}
AvNativeSession *av_session_new(int64_t now) {
    if(!valid_time(now))return NULL;
    AvNativeSession *s=OPENSSL_zalloc(sizeof(*s));if(!s)return NULL;
    s->identity=av_identity_new();s->bootstrap_at=now;s->suspended=1;
    if(!s->identity){av_session_free(s);return NULL;}return s;
}
void av_session_free(AvNativeSession *s){if(s){av_identity_free(s->identity);OPENSSL_clear_free(s,sizeof(*s));}}
static int recovery_needed(const AvNativeSession *s,int64_t now) {
    return s->generation&&(s->recovery||now>=av_identity_expiry(s->identity)||
        (!s->awaiting_lease&&s->lease&&now>=s->lease));
}
int av_session_due(const AvNativeSession *s,int64_t now) {
    if(!s||!valid_time(now)||s->pending)return AV_SESSION_IDLE;
    if(!s->generation)return now>=s->bootstrap_at?AV_AUTH_BOOTSTRAP:AV_SESSION_IDLE;
    if(recovery_needed(s,now))return now>=s->recover_at?AV_AUTH_RECOVER:AV_SESSION_IDLE;
    /* Bootstrap/recovery must learn a confirmed lease before game admission.
     * Rotation requests a fresh lease without extending the preceding one. */
    if(s->awaiting_lease)return now>=s->renew_at?AV_AUTH_RENEW:AV_SESSION_IDLE;
    if(now>=s->rotate_at)return AV_AUTH_ROTATE;
    if(now>=s->renew_at)return AV_AUTH_RENEW;
    if(now>=s->status_at)return AV_AUTH_STATUS;
    return AV_SESSION_IDLE;
}
int av_session_needs_ticket(enum AvAuthOperation op){return op==AV_AUTH_BOOTSTRAP||op==AV_AUTH_RENEW||op==AV_AUTH_RECOVER;}
int av_session_rebind(AvNativeSession *s,int64_t now) {
    if(!s||!valid_time(now))return 0;
    s->pending=0;s->suspended=1;s->recovery=s->generation!=0;
    s->recover_at=now;s->bootstrap_at=now;return 1;
}
int av_session_begin(AvNativeSession *s,int64_t now,AvSessionRequest *out) {
    if(!out)return 0;
    av_auth_clear(out,sizeof(*out));int next=av_session_due(s,now);
    if(next==AV_SESSION_IDLE||s->sequence==UINT64_MAX)return 0;
    out->operation=(enum AvAuthOperation)next;
    if((next==AV_AUTH_BOOTSTRAP||next==AV_AUTH_ROTATE||next==AV_AUTH_RECOVER)&&
       !av_identity_csr(s->identity,out->csr,sizeof(out->csr)))return 0;
    memcpy(out->player_key,s->player_key,sizeof(out->player_key));memcpy(out->fingerprint,s->fingerprint,sizeof(out->fingerprint));
    out->sequence=++s->sequence;s->pending=1;s->pending_operation=out->operation;s->pending_started=now;return 1;
}
static int bounded_token(const char *p,size_t length,int hex) {
    for(size_t i=0;i<length;i++)if(!((p[i]>='0'&&p[i]<='9')||(p[i]>='a'&&p[i]<=(hex?'f':'z'))||
        (!hex&&((p[i]>='A'&&p[i]<='Z')||p[i]=='_'||p[i]=='-'))))return 0;
    return p[length]==0;
}
static void failed(AvNativeSession *s,enum AvAuthOperation op,int result,long status,int64_t now) {
    if(op==AV_AUTH_BOOTSTRAP)s->bootstrap_at=now+60000;
    else if(op==AV_AUTH_RECOVER)s->recover_at=now+60000;
    else if(op==AV_AUTH_RENEW)s->renew_at=now+60000;
    else if(op==AV_AUTH_ROTATE)s->rotate_at=now+30000;
    else s->status_at=now+((status==404||status==405||status==429||(status>=300&&status<400))?60000:15000);
    if(op!=AV_AUTH_BOOTSTRAP&&result==AV_AUTH_REJECTED&&(status==401||status==403||status==409)) {
        s->recovery=1;s->suspended=1;
        if(op!=AV_AUTH_RECOVER)s->recover_at=now;
    }
}
int av_session_complete(AvNativeSession *s,const AvSessionRequest *request,int result,
    long status,const AvAuthReply *reply,int64_t now) {
    if(!s||!request||!s->pending||request->sequence!=s->sequence||request->operation!=s->pending_operation)return 0;
    enum AvAuthOperation op=s->pending_operation;
    /* A backward wall-clock adjustment cannot lengthen a retry or validate a
     * response against an earlier instant than the request itself. */
    if(!valid_time(now)||now<s->pending_started) {
        s->pending=0;failed(s,op,AV_AUTH_BAD_REPLY,0,s->pending_started);return 0;
    }
    s->pending=0;
    if(result!=AV_AUTH_OK||status!=200||!reply) {failed(s,op,result,status,now);return 0;}
    if(op==AV_AUTH_STATUS) {
        if(reply->active!=1)goto invalid;
        s->status_at=now+15000;return 1;
    }
    if(!bounded_token(reply->fingerprint,64,1))goto invalid;
    if(op==AV_AUTH_RENEW) {
        if(strcmp(reply->fingerprint,s->fingerprint)||reply->certificate_expires!=av_identity_expiry(s->identity)||
           reply->expires<=now||reply->expires>reply->certificate_expires)goto invalid;
        s->lease=reply->expires;s->awaiting_lease=0;s->suspended=0;s->recovery=0;
        s->renew_at=later(now+30000,earlier(now+240000,s->lease-90000));
        s->status_at=now+15000;return 1;
    }
    if((op==AV_AUTH_BOOTSTRAP||op==AV_AUTH_RECOVER)&&(!bounded_token(reply->player_key,43,0)||
       (op==AV_AUTH_RECOVER&&strcmp(reply->player_key,s->player_key))))goto invalid;
    if(!memchr(reply->certificate,0,sizeof(reply->certificate))||!memchr(reply->authority,0,sizeof(reply->authority)))goto invalid;
    int prepared=op==AV_AUTH_RECOVER?av_identity_stage_recovery(s->identity,reply->certificate,reply->authority,
        reply->fingerprint,reply->expires,now):av_identity_stage(s->identity,reply->certificate,reply->authority,
        reply->fingerprint,reply->expires,now,op==AV_AUTH_ROTATE?reply->previous_until:0);
    if(!prepared)goto invalid;
    if(!av_identity_commit(s->identity,now)){av_identity_discard(s->identity);goto invalid;}
    if(op==AV_AUTH_BOOTSTRAP)memcpy(s->player_key,reply->player_key,sizeof(s->player_key));
    memcpy(s->fingerprint,reply->fingerprint,sizeof(s->fingerprint));s->generation++;
    s->rotate_at=reply->expires-120000;s->renew_at=now;s->status_at=now+15000;s->awaiting_lease=1;
    s->recovery=0;s->recover_at=now+60000;
    if(op==AV_AUTH_RECOVER)s->suspended=1;
    return 1;
invalid:
    failed(s,op,AV_AUTH_BAD_REPLY,status,now);return 0;
}
void av_session_shift(AvNativeSession *s,int64_t delta) {
    if(!s||!delta)return;
    /* The request instant moves with the corrected clock so its reply is not
     * mistaken for a backward adjustment. Locally scheduled retries move
     * earlier only: a forward correction leaves them due sooner. Leases,
     * certificate deadlines and rotation remain server instants. */
    s->pending_started+=delta;
    if(delta<0){s->bootstrap_at+=delta;s->recover_at+=delta;s->renew_at+=delta;s->status_at+=delta;}
}
AvSessionSnapshot av_session_snapshot(const AvNativeSession *s,int64_t now) {
    AvSessionSnapshot result={0};if(!s||!valid_time(now))return result;
    result.initialized=s->generation!=0;result.pending=s->pending;result.requires_recovery=recovery_needed(s,now);
    result.certificate_expires=av_identity_expiry(s->identity);result.lease_expires=s->lease;result.generation=s->generation;
    result.admission_ready=result.initialized&&!s->suspended&&!result.requires_recovery&&now<s->lease&&now<result.certificate_expires;
    return result;
}
int av_session_credentials(AvNativeSession *s,int64_t now,char cert[AV_NATIVE_PEM_CAPACITY],
    char key[AV_NATIVE_PEM_CAPACITY],char player_key[44]) {
    if(cert)av_auth_clear(cert,AV_NATIVE_PEM_CAPACITY);
    if(key)av_auth_clear(key,AV_NATIVE_PEM_CAPACITY);
    if(player_key)av_auth_clear(player_key,44);
    if(!cert||!key||!player_key||!av_session_snapshot(s,now).admission_ready)return 0;
    if(!av_identity_certificate(s->identity,cert,AV_NATIVE_PEM_CAPACITY)||!av_identity_private_key(s->identity,key,AV_NATIVE_PEM_CAPACITY)) {
        av_auth_clear(cert,AV_NATIVE_PEM_CAPACITY);av_auth_clear(key,AV_NATIVE_PEM_CAPACITY);return 0;
    }
    memcpy(player_key,s->player_key,44);return 1;
}
