/* AwesomEver module: loads the player certificate and key for the game's HTTPS connections using the game's own file readers.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
#include "tls_handshake.h"
#include <stddef.h>
static void *read_file(const char *path,const AvTlsHandshakeApi *api,int certificate) {
    void *method=api->file_method(),*bio,*value=NULL;
    if(!method || !(bio=api->bio_new(method)))return NULL;
    /* BIO_C_SET_FILENAME, BIO_CLOSE|BIO_FP_READ. The native BIO opens the
     * filename; the adapter never constructs a foreign runtime stream. */
    if(api->bio_ctrl(bio,108,3,(void *)path)>0)
        value=(certificate?api->read_certificate:api->read_private_key)(bio,NULL,NULL,NULL);
    api->bio_free(bio);return value;
}
int av_tls_handshake_credentials(void *ssl,const char *certificate,const char *key,
                                 const AvTlsHandshakeApi *api) {
    void *leaf=NULL,*private_key=NULL;int accepted=0;
    if(!ssl||!certificate||!*certificate||!key||!*key||!api||!api->file_method||
       !api->bio_new||!api->bio_ctrl||!api->bio_free||!api->read_certificate||
       !api->read_private_key||!api->free_certificate||!api->free_private_key||
       !api->use_certificate||!api->use_private_key)return 0;
    leaf=read_file(certificate,api,1);if(!leaf)goto done;
    private_key=read_file(key,api,0);if(!private_key)goto done;
    if(api->use_certificate(ssl,leaf)!=1)goto done;
    if(api->use_private_key(ssl,private_key)!=1)goto done;
    accepted=1;
done:
    if(private_key)api->free_private_key(private_key);
    if(leaf)api->free_certificate(leaf);
    return accepted;
}
