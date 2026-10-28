#include "store_url.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
#define OLD "http://awesomenauts.com/carousel-redirect.html#http://store.steampowered.com/bundle/"
int main(void) {
    char out[64];assert(av_store_url(OLD "5386",out,sizeof(out)));
    assert(!strcmp(out,"https://store.steampowered.com/bundle/5386"));
    const char *other[]={"https://store.steampowered.com/app/605940", "C:\\game.exe",OLD,OLD "0",OLD "5386?x=1",OLD "5386#evil",OLD "5386/../../x",OLD "12345678901", "http://evil.com/#" OLD "5386"};
    for(size_t i=0;i<sizeof(other)/sizeof(*other);i++)assert(!av_store_url(other[i],out,sizeof(out)));
    assert(!av_store_url(NULL,out,sizeof(out)));assert(!av_store_url(OLD "5386",out,sizeof("https://store.steampowered.com/bundle/5386")-1));
    assert(av_store_url(OLD "5386",out,sizeof("https://store.steampowered.com/bundle/5386")));puts("store URL normalization passed");return 0;
}
