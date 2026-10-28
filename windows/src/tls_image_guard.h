#ifndef AV_TLS_IMAGE_GUARD_H
#define AV_TLS_IMAGE_GUARD_H
#include <stddef.h>
/* Restore only the HTTPS and optional paired NAT hostname slots in a private
 * verification buffer. The Windows verifier first validates/reconstructs a V2
 * embedded layout when present; original code remains covered by its pinned hash. */
int av_tls_normalize_endpoints(unsigned char *bytes,size_t size);
#ifdef _WIN32
#include <windows.h>
HANDLE av_tls_verified_game(const WCHAR *path,const char *expected_sha256);
#endif
#endif
