#ifndef AV_STORE_URL_H
#define AV_STORE_URL_H
#include <stddef.h>
/* Returns 1 only for the owned client's obsolete numeric Steam bundle link. */
int av_store_url(const char *input,char *output,size_t capacity);
#endif
