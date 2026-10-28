#ifndef AV_STEAM_STARTUP_H
#define AV_STEAM_STARTUP_H

/* Called on the game entry thread, outside loader lock, before DirectX.
 * Hand the successful initialization to the game's first SteamAPI_Init call
 * instead of initializing twice. A failed attempt is retried by the game.
 * No tickets, callbacks or session workers run before the game's own call. */
typedef struct { unsigned char pending; } AvSteamStartup;
static inline void av_steam_startup_prepare(AvSteamStartup *state, unsigned char (*init)(void)) {
    state->pending=init();
}
static inline unsigned char av_steam_startup_init(AvSteamStartup *state, unsigned char (*init)(void)) {
    unsigned char ready=state->pending;
    state->pending=0;
    return ready?ready:init();
}
static inline void av_steam_startup_shutdown(AvSteamStartup *state) {
    state->pending=0;
}
#endif
