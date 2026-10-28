#ifndef AV_NATIVE_STEAM_TICKETS_H
#define AV_NATIVE_STEAM_TICKETS_H
#include <windows.h>
#include <stdint.h>
typedef struct AvSteamTickets AvSteamTickets;
#define AV_STEAM_TICKET_CAPACITY 2560
enum {AV_STEAM_IDLE,AV_STEAM_WAITING,AV_STEAM_READY,AV_STEAM_FAILED};
/* Attach to the owned, already initialized game SDK. This module neither
 * initializes/shuts down Steam nor runs its callbacks; the game owns both.
 * Every call and callback must run on the attaching SDK thread. Move ticket
 * copies/decisions through queues when doing HTTPS on a worker thread.
 * The existing Steam DLL is verified/held, never installed or replaced. */
AvSteamTickets *av_steam_tickets_attach(const wchar_t *game_directory,HMODULE library);
int av_steam_tickets_begin(AvSteamTickets *tickets);
int av_steam_tickets_poll(AvSteamTickets *tickets);
int av_steam_tickets_copy(AvSteamTickets *tickets,unsigned char output[AV_STEAM_TICKET_CAPACITY],uint32_t *length);
/* accepted is set only after server verification AND native session commit.
 * A rejected candidate leaves the previous active SDK handle alive. */
int av_steam_tickets_decide(AvSteamTickets *tickets,int accepted);
uint64_t av_steam_tickets_platform_id(AvSteamTickets *tickets);
int av_steam_tickets_detach(AvSteamTickets *tickets);
#endif
