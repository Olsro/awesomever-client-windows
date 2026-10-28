#ifndef AWESOMEVER_LADDER_SESSION_H
#define AWESOMEVER_LADDER_SESSION_H
#include "ladder_transport.h"
#define AV_SESSION_BYTES 8192
/* Caller owns and clears every byte; no borrowed pointers into decrypted data. */
typedef struct {
    AvLadderTransport transport;
    char endpoint[1001],ca_file[4096],pin[53],key[44],identity_file[4096];
} AvLadderSession;
int av_ladder_session_parse(AvLadderSession *,const uint8_t *,size_t);
#ifdef _WIN32
__declspec(dllexport) int av_ladder_session_load(AvLadderSession *);
#endif
#endif
