#ifndef AWESOMEVER_LADDER_STARTUP_H
#define AWESOMEVER_LADDER_STARTUP_H
#include <windows.h>
#include "ladder_transport.h"
/* Configure once before the game starts. The provider only copies public
 * transport settings and lifetime-stable callbacks, never persisted secrets. */
typedef int (*AvLadderConfigSource)(void *,AvLadderTransport *);
int av_ladder_startup_configure(AvLadderConfigSource,void *);
#define AV_START_MESSAGE L"Awesomever.PrivateLadder.Start.20261006"
#define AV_STATUS_MESSAGE L"Awesomever.PrivateLadder.Status.20261006"
enum {AV_START_IDLE=0,AV_START_WAITING=1,AV_START_INSTALLED=2,
 AV_START_CONFIG=10,AV_START_WINDOW=11,AV_START_CLIENT=12,AV_START_IDENTITY=13,
 AV_START_TIMEOUT=14,AV_START_TIMER=15,AV_START_CHANGED=16,AV_START_CLEANUP=17,
 AV_START_BUSY=18,AV_START_STOPPED=19};
__declspec(dllexport) LRESULT CALLBACK av_ladder_startup_hook(int,WPARAM,LPARAM);
__declspec(dllexport) int av_ladder_startup_begin(HWND,HWND);
__declspec(dllexport) int av_ladder_startup_end(void);
#endif
