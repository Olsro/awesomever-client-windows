#include "ladder_startup.h"
#include "ladder_session.h"
#include "ladder_native_hooks.h"
#include "code_lifetime.h"
/* AwesomEver module: starts and stops the private Ladder (ranking) together
 * with the game's own windows, so the ranking hooks are only live while the
 * game's ranking screen exists. It verifies the original game bytes before
 * changing anything; on any mismatch that change is skipped and the game
 * keeps its original behaviour. */
/* Diagnostic table for av_ladder_startup_diagnostic. No secrets or pointers.
 *   [0] schema (always 1)
 *   [1] the furthest stage reached by the last start attempt:
 *         1 reading the saved ranking configuration
 *         2 pinning the code for the process lifetime
 *         3 opening the ranking client
 *         4 checking the ranking belongs to this player
 *   [2] the status reported to the game (see AV_START_* below)
 *   [3] how many start attempts were made
 * Status codes (ladder_startup.h): 0 idle, 1 waiting for the ranking feed,
 * 2 installed; 10 no saved configuration, 11 the request did not come from
 * the game's own visible window, 12 the ranking client could not start,
 * 13 the saved ranking belongs to a different player, 14 timeout, 15 timer
 * failure, 16 the player changed, 17 cleanup still running, 18 another
 * start or stop is in progress, 19 stopped. */
/* schema, last startup stage, last status, attempts; no secrets/pointers. */
__declspec(dllexport) volatile uint32_t av_ladder_startup_diagnostic[4]={1,0,0,0};
#define START_STAGE(value) (av_ladder_startup_diagnostic[1]=(value))
static AvLadderConfigSource configuration;
static void *configuration_context;
static struct {
    AvLadderBridge *bridge,*retired;HWND window,reply;DWORD thread,started;
    volatile LONG installed,armed,stop_requested;int status;volatile LONG cleaning;
    uint64_t own_id,epoch;AvLadderMemoryTransport memory;
} boot;
int av_ladder_startup_configure(AvLadderConfigSource source,void *context) {
    if(!source||configuration||boot.bridge||boot.installed)return 0;
    configuration=source;configuration_context=context;return 1;
}
static int admitted(void) {
    return !boot.epoch||(boot.memory.admission_epoch&&
        boot.memory.admission_epoch(boot.memory.context,boot.own_id)==boot.epoch);
}
static void notice(int status) {
    boot.status=status;av_ladder_startup_diagnostic[2]=(uint32_t)status;
    if(IsWindow(boot.reply)) PostMessageW(boot.reply,RegisterWindowMessageW(AV_STATUS_MESSAGE),status,GetCurrentProcessId());
}
static DWORD WINAPI cleanup(LPVOID pointer) {
    /* Join on this control thread only. Retain any still-live detached worker. */
    int ok=av_ladder_bridge_stop(pointer);
    if(!ok) ok=av_ladder_bridge_stop(pointer);
    if(ok) boot.retired=NULL;
    InterlockedExchange(&boot.cleaning,ok?0:2);return 0;
}
int av_ladder_startup_end(void) {
    HANDLE thread;AvLadderBridge *b=boot.bridge;
    if(b && InterlockedCompareExchange(&boot.armed,0,0) && !av_ladder_hooks_frame_owner(b)) {
        if(!av_ladder_hooks_cancel_bootstrap(b)) {
            InterlockedExchange(&boot.stop_requested,1);return AV_START_WAITING;
        }
    }
    if(b && !boot.installed && GetCurrentThreadId()!=boot.thread) return AV_START_WINDOW;
    if(b && (!av_ladder_hooks_uninstall(b) || !av_ladder_bridge_detach(b))) {
        notice(AV_START_CLEANUP);return AV_START_CLEANUP;
    }
    boot.bridge=NULL;InterlockedExchange(&boot.installed,0);InterlockedExchange(&boot.stop_requested,0);
    if(b) {
        boot.retired=b;InterlockedExchange(&boot.cleaning,1);
        thread=CreateThread(NULL,0,cleanup,b,0,NULL);
        if(thread) CloseHandle(thread);
        else {InterlockedExchange(&boot.cleaning,2);notice(AV_START_CLEANUP);return AV_START_CLEANUP;}
    }
    notice(AV_START_STOPPED);return AV_START_STOPPED;
}
static int frame_step(void) {
    int state,status;
    if(InterlockedCompareExchange(&boot.stop_requested,0,0)||!admitted()) {
        (void)av_ladder_startup_end();return 0;
    }
    if(boot.installed!=2) START_STAGE(9);
    state=av_ladder_hooks_code_state(boot.bridge);
    if(state<0 || (!state && GetTickCount()-boot.started>=30000)) {
        status=av_ladder_startup_end();
        if(status==AV_START_STOPPED) notice(state<0?AV_START_CLIENT:AV_START_TIMEOUT);
        return 0;
    }
    if(!state) return 1;
    if(InterlockedCompareExchange(&boot.installed,2,1)==1) {START_STAGE(100);notice(AV_START_INSTALLED);}
    return 1;
}
static int step(void) {
    int status;AvLadderSeasonMetadata metadata;
    /* Once armed, only the verified native frame may access the bridge. */
    if(InterlockedCompareExchange(&boot.installed,0,0)) {
        if(boot.installed==1 && GetTickCount()-boot.started>=30000) {
            status=av_ladder_startup_end();if(status==AV_START_STOPPED) notice(AV_START_TIMEOUT);
        }
        return boot.status;
    }
    START_STAGE(5);
    if(!admitted()||!av_ladder_bridge_ranking(boot.bridge) || !av_ladder_bridge_identity_matches(boot.bridge)) {
        status=av_ladder_startup_end();if(status==AV_START_STOPPED) notice(AV_START_CHANGED);
        return boot.status;
    }
    START_STAGE(6);
    (void)av_ladder_bridge_pump(boot.bridge);
    if(av_ladder_bridge_metadata(boot.bridge,0,&metadata)) {
        START_STAGE(7);
        if(av_ladder_hooks_install(boot.bridge)) {
            InterlockedExchange(&boot.installed,1);
            InterlockedExchange(&boot.armed,1);
            START_STAGE(8);
            if(av_ladder_hooks_arm_frame(boot.bridge,frame_step)) notice(AV_START_WAITING);
            else {InterlockedExchange(&boot.armed,0);InterlockedExchange(&boot.installed,0);(void)av_ladder_startup_end();notice(AV_START_CLIENT);}
        }
        else {status=av_ladder_startup_end();if(status==AV_START_STOPPED) notice(AV_START_CLIENT);}
    } else if(GetTickCount()-boot.started>=30000) {
        status=av_ladder_startup_end();if(status==AV_START_STOPPED) notice(AV_START_TIMEOUT);
    }
    return boot.status;
}
int av_ladder_startup_begin(HWND window,HWND reply) {
    DWORD pid=0,thread;AvLadderSession config;HMODULE pinned;AvLadderBridge *b;
    thread=GetWindowThreadProcessId(window,&pid);
    if(pid!=GetCurrentProcessId() || thread!=GetCurrentThreadId() || !IsWindowVisible(window) || GetWindow(window,GW_OWNER)) return AV_START_WINDOW;
    if(boot.bridge) {
        if(boot.thread!=thread || boot.window!=window) return AV_START_BUSY;
        boot.reply=reply;return step();
    }
    if(InterlockedCompareExchange(&boot.cleaning,0,0)) return AV_START_BUSY;
    InterlockedExchange(&boot.armed,0);InterlockedExchange(&boot.stop_requested,0);
    boot.reply=reply;boot.window=window;boot.thread=thread;
    InterlockedIncrement((volatile LONG *)&av_ladder_startup_diagnostic[3]);START_STAGE(1);
    ZeroMemory(&config,sizeof(config));
    if(!(configuration?configuration(configuration_context,&config.transport):av_ladder_session_load(&config))) {
        SecureZeroMemory(&config,sizeof(config));notice(AV_START_CONFIG);return AV_START_CONFIG;
    }
    boot.own_id=config.transport.own_platform_id;boot.epoch=0;ZeroMemory(&boot.memory,sizeof(boot.memory));
    if(config.transport.memory) {
        boot.memory=*config.transport.memory;
        boot.epoch=boot.memory.admission_epoch?boot.memory.admission_epoch(boot.memory.context,boot.own_id):0;
        if(!boot.epoch){SecureZeroMemory(&config,sizeof(config));notice(AV_START_CONFIG);return AV_START_CONFIG;}
    }
    /* Pin before starting any worker or asynchronous cleanup. A laboratory
     * external hook can then be removed; the integrated game owns its hook. */
    START_STAGE(2);
    if(!av_memory_code_pin((uintptr_t)av_ladder_startup_begin,&pinned)) {
        SecureZeroMemory(&config,sizeof(config));notice(AV_START_CLIENT);return AV_START_CLIENT;
    }
    START_STAGE(3);
    b=av_ladder_bridge_open(&config.transport);SecureZeroMemory(&config,sizeof(config));
    if(!b) {notice(AV_START_CLIENT);return AV_START_CLIENT;}
    boot.bridge=b;
    START_STAGE(4);
    if(!av_ladder_bridge_identity_matches(b)) {
        (void)av_ladder_startup_end();notice(AV_START_IDENTITY);return AV_START_IDENTITY;
    }
    boot.started=GetTickCount();notice(AV_START_WAITING);return step();
}
LRESULT CALLBACK av_ladder_startup_hook(int code,WPARAM removed,LPARAM pointer) {
    if(code>=0 && removed==PM_REMOVE && pointer) {
        MSG *message=(MSG *)pointer;
        if(message->message==RegisterWindowMessageW(AV_START_MESSAGE) && message->hwnd) {
            int result=AV_START_WINDOW;HWND reply=(HWND)message->wParam;
            if(message->lParam==1) result=av_ladder_startup_begin(message->hwnd,reply);
            else if(message->lParam==2) {boot.reply=reply;result=av_ladder_startup_end();}
            if(IsWindow(reply)) PostMessageW(reply,RegisterWindowMessageW(AV_STATUS_MESSAGE),result,GetCurrentProcessId());
            /* No timer or substituted window procedure. The integrated Steam
             * callback (or laboratory launcher) schedules this window handoff.
             * After installation the original game loop pumps the ranking slot. */
            message->message=WM_NULL;message->wParam=0;message->lParam=0;
        }
    }
    return CallNextHookEx(NULL,code,removed,pointer);
}
