#include "steam_startup.h"
#include <assert.h>
#include <stdio.h>
static unsigned calls;
static unsigned char available;
static unsigned char init(void) { ++calls;return available; }
int main(void) {
    AvSteamStartup state={0};
    available=1;
    av_steam_startup_prepare(&state,init);
    assert(calls==1);
    assert(av_steam_startup_init(&state,init)==1&&calls==1);
    av_steam_startup_shutdown(&state);
    assert(av_steam_startup_init(&state,init)==1&&calls==2);
    /* Steam unavailable at startup must not permanently cache failure. */
    available=0;calls=0;
    av_steam_startup_prepare(&state,init);
    assert(calls==1);
    assert(av_steam_startup_init(&state,init)==0&&calls==2);
    available=1;
    assert(av_steam_startup_init(&state,init)==1&&calls==3);
    /* A shutdown before the game's first init invalidates the early result. */
    calls=0;av_steam_startup_prepare(&state,init);
    av_steam_startup_shutdown(&state);available=0;
    assert(av_steam_startup_init(&state,init)==0&&calls==2);
    puts("Steam startup lifecycle: passed");
    return 0;
}
