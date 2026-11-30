/* In-process integration for the owned 3280710 executable. Installed before
 * the entry point, outside loader lock. Steam keeps its original API result,
 * callback pump and shutdown; this adapter owns only its additional tickets. */
/* Plain-English walkthrough: av_native_game_install is the single entry point
 * of the patch, called once before the game's own start-up code runs.
 *  1. Refuse to run twice.
 *  2. Check that the file on disk is the expected original game build; in the
 *     memory-launch profile the launcher's exact hash is enforced as well.
 *  3. Register the memory block the launcher prepared for this code (memory
 *     launch only; see code_lifetime.c).
 *  4. Locate the game's own Steam library, lock it against file changes and
 *     verify the three Steam functions the game calls are the expected ones.
 *  5. Install each fix module in turn. Every module first verifies the
 *     original bytes it wants to touch; any mismatch skips that module and
 *     leaves the game's original behaviour in place.
 *  6. Swap the game's Steam start/step/shutdown slots for wrappers that keep
 *     the player login alive around Steam's own calls. Steam still does all
 *     of its own work.
 * If any step fails, the function returns a diagnostic code (table below),
 * installs nothing further, and the game simply runs unpatched. */
/* Diagnostic table — what each return code of av_native_game_install means.
 * Nothing is ever partially installed: a code other than 0 means the patch
 * stopped before changing anything it had not already verified.
 *   0  everything installed
 *   80 the patch is already installed
 *   81 the game file path could not be read
 *   82 the file on disk is not the expected original build 3280710
 *   83 the game file path has an unexpected shape
 *   84 the Steam library next to the game could not be found
 *   85 the Steam library could not be locked against file changes
 *   86 the Steam library could not be loaded
 *   87 the game's Steam function slots differ from the expected original
 *   88 the patch code could not be pinned for the process lifetime
 *   89/90 the Steam function slots could not be (re)written safely
 *   91 the ranking configuration was refused
 *   92 the game's browser-link slot differs from the expected original
 *   93/94 the browser-link slot could not be (re)written safely
 *   95  server announcements module did not match the original bytes
 *   96  achievement stutter module did not match the original bytes
 *   97  object creation module did not match the original bytes
 *   98  rotation module did not match the original bytes
 *   99  name ordering module did not match the original bytes
 *   100 overlay position module did not match the original bytes
 *   101 party migration module did not match the original bytes
 *   102 settings key module did not match the original bytes
 *   103 live manifest module did not match the original bytes
 *   104 replay chat module did not match the original bytes
 *   105 the launcher's memory block failed validation (memory launch only)
 * Other non-zero codes come from the HTTPS installer
 * (av_native_tls_install_trusted_provider) with the same meaning: stop,
 * change nothing. */
#include "native_runtime.h"
#include "tls_memory.h"
#include "tls_trust.h"
#include "tls_image_guard.h"
#include "tls_clock.h"
#include "owned_steam_library.h"
#include "native_game_config.h"
#include "ladder_startup.h"
#include "ladder_transport.h"
#include "store_url.h"
#include "steam_startup.h"
#include "system_announcement.h"
#include "achievement_cache.h"
#include "behavior_dispatch.h"
#include "rotation_update.h"
#include "name_compare.h"
#include "replay_chat_target.h"
#include "startup_migration.h"
#include "overlay_position.h"
#include "config_keys.h"
#include "live_manifest.h"
#include "code_lifetime.h"
#include <stdint.h>
extern DWORD WINAPI av_native_tls_install_trusted_provider(LPVOID);
/* Public bounded diagnostics only. Never credentials, pointers or Steam IDs.
 * Index meaning:
 *   0 schema   1 install       2 init            3 callback
 *   4 accepted TLS copies      5 refused TLS copies
 *   6 operation                7 result
 *   8 HTTP status              9 completions
 *  10 thread fault            11 shutdowns      12 runtime start failures */
__declspec(dllexport) volatile LONG av_native_game_status[13]={1};
static SRWLOCK state_lock=SRWLOCK_INIT;
static AvNativeRuntime *runtime,*retired;
static HMODULE steam_library;
static wchar_t directory[MAX_PATH];
static volatile LONG installed,steam_active;
static DWORD owner,retry_at;
static HMODULE native_module;
static HINSTANCE (WINAPI *open_shell)(HWND,LPCSTR,LPCSTR,LPCSTR,LPCSTR,INT);
static HINSTANCE WINAPI open_store_link(HWND window,LPCSTR operation,LPCSTR file,LPCSTR parameters,LPCSTR folder,INT show) {
    char direct[64];
    const char *target=operation&&!strcmp(operation,"open")&&av_store_url(file,direct,sizeof(direct))?direct:file;
    return open_shell(window,operation,target,parameters,folder,show);
}
static HHOOK ladder_hook;
static HWND ladder_window;
static DWORD ladder_posted;
static int ladder_was_ready;
static uint64_t ladder_epoch(void *unused,uint64_t expected) {
    (void)unused;uint64_t epoch=0;AcquireSRWLockShared(&state_lock);
    if(runtime)epoch=av_runtime_admission_epoch(runtime,expected);
    ReleaseSRWLockShared(&state_lock);return epoch;
}
static int ladder_credentials(void *unused,uint64_t expected,AvLadderCredentials *out) {
    (void)unused;int ready=0;ZeroMemory(out,sizeof(*out));AcquireSRWLockShared(&state_lock);
    if(runtime)ready=av_runtime_bound_credentials(runtime,expected,out->certificate,out->private_key,out->player_key,&out->epoch);
    ReleaseSRWLockShared(&state_lock);return ready;
}
static const AvLadderMemoryTransport ladder_memory={AV_GAME_SERVER_AUTHORITY,ladder_credentials,ladder_epoch,NULL};
static int ladder_configuration(void *unused,AvLadderTransport *out) {
    (void)unused;uint64_t platform=0,epoch=0;ZeroMemory(out,sizeof(*out));
    AcquireSRWLockShared(&state_lock);
    if(runtime){platform=av_runtime_platform_id(runtime);epoch=av_runtime_admission_epoch(runtime,platform);}
    ReleaseSRWLockShared(&state_lock);if(!epoch)return 0;
    out->endpoint=AV_GAME_LADDER_ORIGIN;out->public_key_pin=AV_GAME_SERVER_PIN;
    out->own_platform_id=platform;out->memory=&ladder_memory;return 1;
}
typedef struct {HWND window;DWORD thread;int conflict;} LadderWindow;
static BOOL CALLBACK find_ladder_window(HWND window,LPARAM argument) {
    LadderWindow *out=(LadderWindow *)argument;DWORD process=0,thread=GetWindowThreadProcessId(window,&process);
    if(process==GetCurrentProcessId()&&IsWindowVisible(window)&&!GetWindow(window,GW_OWNER)) {
        if(out->window&&out->window!=window)out->conflict=1;
        out->window=window;out->thread=thread;
    }
    return TRUE;
}
static void ladder_tick(int ready) {
    if(!ready){if(ladder_was_ready)(void)av_ladder_startup_end();ladder_was_ready=0;return;}
    ladder_was_ready=1;DWORD now=GetTickCount();if(now-ladder_posted<250)return;ladder_posted=now;
    LadderWindow found={0};if(!EnumWindows(find_ladder_window,(LPARAM)&found)||found.conflict||!found.window)return;
    if(ladder_hook&&ladder_window!=found.window){UnhookWindowsHookEx(ladder_hook);ladder_hook=NULL;}
    if(!ladder_hook) {
        ladder_hook=SetWindowsHookExW(WH_GETMESSAGE,av_ladder_startup_hook,native_module,found.thread);
        if(!ladder_hook)return;
        ladder_window=found.window;
    }
    /* Internal scheduling only: the already guarded window-to-game-frame
     * handoff owns installation. No helper process, timer or WndProc swap. */
    PostMessageW(ladder_window,RegisterWindowMessageW(AV_START_MESSAGE),0,1);
}
static unsigned char (__cdecl *steam_init)(void);
static AvSteamStartup steam_startup;
static void (__cdecl *steam_callbacks)(void),(__cdecl *steam_shutdown)(void);
static void wrong_thread(void) {
    InterlockedIncrement(&av_native_game_status[10]);
    /* The pinned client's known lifecycle must remain serialized. Continuing
     * after cross-thread SDK shutdown could use destroyed Steam interfaces. */
    TerminateProcess(GetCurrentProcess(),78);ExitProcess(78);
}
static int credentials(void *unused,char cert[AV_TLS_PEM_CAPACITY],char key[AV_TLS_PEM_CAPACITY]) {
    (void)unused;char player[44];int ready=0;
    AcquireSRWLockShared(&state_lock);
    if(runtime)ready=av_runtime_credentials(runtime,cert,key,player);
    ReleaseSRWLockShared(&state_lock);SecureZeroMemory(player,sizeof(player));
    InterlockedIncrement(&av_native_game_status[ready?4:5]);return ready;
}
static unsigned char __cdecl initialize(void) {
    av_achievement_cache_reset();
    av_overlay_position_reset();
    unsigned char ok=av_steam_startup_init(&steam_startup,steam_init);InterlockedIncrement(&av_native_game_status[2]);
    if(ok&&!av_achievement_cache_start((uintptr_t)steam_library)){TerminateProcess(GetCurrentProcess(),96);ExitProcess(96);}
    if(ok&&!av_overlay_position_start((uintptr_t)steam_library)){TerminateProcess(GetCurrentProcess(),100);ExitProcess(100);}
    InterlockedExchange(&steam_active,ok!=0);return ok;
}
static void __cdecl callbacks(void) {
    av_live_manifest_admission(0);
    steam_callbacks();InterlockedIncrement(&av_native_game_status[3]);
    if(!InterlockedCompareExchange(&steam_active,0,0))return;
    DWORD thread=GetCurrentThreadId();
    if(!owner)owner=thread;
    if(owner!=thread)wrong_thread();
    if(retired) {
        if(!av_runtime_destroy(retired))return;
        retired=NULL;
    }
    if(!runtime) {
        DWORD now=GetTickCount();if(retry_at&&(LONG)(now-retry_at)<0)return;
        retry_at=now+1000;
        AvAuthTransport config={AV_GAME_BOOTSTRAP_ORIGIN,AV_GAME_SERVER_AUTHORITY,AV_GAME_SERVER_PIN};
        AvNativeRuntime *created=av_runtime_start(directory,steam_library,&config);
        if(!created){InterlockedIncrement(&av_native_game_status[12]);return;}
        AcquireSRWLockExclusive(&state_lock);runtime=created;ReleaseSRWLockExclusive(&state_lock);
        av_achievement_cache_user(av_runtime_platform_id(created));
    }
    AvRuntimeSnapshot state=av_runtime_snapshot(runtime);
    if(state.paused&&!state.stopped) {
        DWORD now=GetTickCount();if(retry_at&&(LONG)(now-retry_at)<0)return;
        retry_at=now+1000;
        int resumed=av_runtime_resume(runtime,directory,steam_library);
        if(resumed==AV_RUNTIME_DIFFERENT_ACCOUNT) {
            av_achievement_cache_user(0);
            AcquireSRWLockExclusive(&state_lock);retired=runtime;runtime=NULL;ReleaseSRWLockExclusive(&state_lock);
            av_runtime_stop(retired);return;
        }
        if(resumed!=AV_RUNTIME_RESUMED)return;
        av_achievement_cache_user(av_runtime_platform_id(runtime));
    }
    if(!av_runtime_tick(runtime)) {
        AcquireSRWLockExclusive(&state_lock);retired=runtime;runtime=NULL;ReleaseSRWLockExclusive(&state_lock);
        av_runtime_stop(retired);return;
    }
    AvRuntimeSnapshot snapshot=av_runtime_snapshot(runtime);
    InterlockedExchange(&av_native_game_status[6],snapshot.operation);
    InterlockedExchange(&av_native_game_status[7],snapshot.result);
    InterlockedExchange(&av_native_game_status[8],(LONG)snapshot.http_status);
    InterlockedExchange(&av_native_game_status[9],(LONG)snapshot.completed);
    av_live_manifest_admission(snapshot.session.admission_ready);
    ladder_tick(snapshot.session.admission_ready);
}
static void __cdecl shutdown_steam(void) {
    av_live_manifest_admission(0);
    av_achievement_cache_stop();
    av_overlay_position_stop();
    av_steam_startup_shutdown(&steam_startup);
    InterlockedExchange(&steam_active,0);InterlockedIncrement(&av_native_game_status[11]);
    if(owner&&owner!=GetCurrentThreadId())wrong_thread();
    /* The SDK may be reinitialized by the game. Keep the native RSA/session
     * worker for the same account, but cancel SDK handles before teardown.
     * On final process exit the OS releases the suspended worker. */
    if(runtime&&!av_runtime_pause(runtime)) {
        AcquireSRWLockExclusive(&state_lock);retired=runtime;runtime=NULL;ReleaseSRWLockExclusive(&state_lock);
    }
    ladder_tick(0);
    if(retired){av_runtime_stop(retired);if(av_runtime_destroy(retired))retired=NULL;}
    steam_shutdown();
}
__declspec(dllexport) DWORD WINAPI av_native_game_install(LPVOID unused) {
    HMODULE game=GetModuleHandleW(NULL),pinned;HANDLE file;
    WCHAR path[MAX_PATH];DWORD length,protection,restored;uintptr_t image=(uintptr_t)game;
    if(InterlockedCompareExchange(&installed,1,0))return 80;
    length=GetModuleFileNameW(game,path,MAX_PATH);if(!length||length>=MAX_PATH)return 81;
    file=av_tls_verified_game(path,unused?"dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b":NULL);
    if(file==INVALID_HANDLE_VALUE)return 82;
    CloseHandle(file);
    if(!av_memory_code_register(unused))return 105;
    WCHAR *slash=wcsrchr(path,L'\\');if(!slash)return 83;*slash=0;wcscpy(directory,path);
    WCHAR sdk[MAX_PATH];if(!owned_steam_library_path(directory,sdk))return 84;
    file=owned_steam_library_lock(sdk);if(file==INVALID_HANDLE_VALUE)return 85;
    steam_library=GetModuleHandleW(sdk);if(!steam_library){CloseHandle(file);return 86;}
    FARPROC init=GetProcAddress(steam_library,"SteamAPI_Init"),pump=GetProcAddress(steam_library,"SteamAPI_RunCallbacks"),stop=GetProcAddress(steam_library,"SteamAPI_Shutdown");
    uintptr_t *slots=(uintptr_t *)(image+0xaa15a4);
    if(!init||!pump||!stop||slots[0]!=(uintptr_t)pump||slots[1]!=(uintptr_t)init||slots[2]!=(uintptr_t)stop){CloseHandle(file);return 87;}
    memcpy(&steam_init,&init,sizeof(init));memcpy(&steam_callbacks,&pump,sizeof(pump));memcpy(&steam_shutdown,&stop,sizeof(stop));
    if(!av_memory_code_pin((uintptr_t)av_native_game_install,&pinned)){CloseHandle(file);return 88;}
    native_module=pinned;
    /* Pinned owned executable only. Preserve all shell operations except the
     * exact dead storefront redirect; no credentials or arbitrary fragments. */
    HMODULE shell=GetModuleHandleW(L"shell32.dll");
    FARPROC execute=shell?GetProcAddress(shell,"ShellExecuteA"):NULL;
    uintptr_t *browser_slot=(uintptr_t *)(image+0xaa13b4);
    if(!execute||*browser_slot!=(uintptr_t)execute){CloseHandle(file);return 92;}
    memcpy(&open_shell,&execute,sizeof(execute));
    if(!av_ladder_startup_configure(ladder_configuration,NULL)){CloseHandle(file);return 91;}
    AvTlsTrustedProvider binding;ZeroMemory(&binding,sizeof(binding));binding.credentials.source=credentials;
    binding.authority=AV_GAME_SERVER_AUTHORITY;binding.authority_length=sizeof(AV_GAME_SERVER_AUTHORITY)-1;
    /* Game TLS checks certificate dates at server time once a PC clock error is known. */
    av_tls_clock_install(av_runtime_server_seconds);
    av_ladder_transport_server_clock(av_runtime_server_seconds);
    DWORD status=av_native_tls_install_trusted_provider(&binding);if(status){CloseHandle(file);return status;}
    if(!av_system_announcement_install(image)){CloseHandle(file);return 95;}
    if(!av_achievement_cache_install(image)){CloseHandle(file);return 96;}
    if(!av_behavior_dispatch_install(image)){CloseHandle(file);return 97;}
    if(!av_rotation_update_install(image)){CloseHandle(file);return 98;}
    if(!av_name_compare_install(image)){CloseHandle(file);return 99;}
    if(!av_startup_migration_install(image)){CloseHandle(file);return 101;}
    if(!av_overlay_position_install(image)){CloseHandle(file);return 100;}
    if(!av_config_keys_install(image)){CloseHandle(file);return 102;}
    if(!av_live_manifest_install(image)){CloseHandle(file);return 103;}
    if(!av_replay_chat_target_install(image)){CloseHandle(file);return 104;}
    if(!VirtualProtect(slots,3*sizeof(*slots),PAGE_READWRITE,&protection)){CloseHandle(file);return 89;}
    InterlockedExchangePointer((PVOID volatile *)&slots[0],(void *)(uintptr_t)callbacks);
    InterlockedExchangePointer((PVOID volatile *)&slots[1],(void *)(uintptr_t)initialize);
    InterlockedExchangePointer((PVOID volatile *)&slots[2],(void *)(uintptr_t)shutdown_steam);
    int protected=VirtualProtect(slots,3*sizeof(*slots),protection,&restored);CloseHandle(file);
    if(!protected)return 90;
    if(!VirtualProtect(browser_slot,sizeof(*browser_slot),PAGE_READWRITE,&protection))return 93;
    InterlockedExchangePointer((PVOID volatile *)browser_slot,(void *)(uintptr_t)open_store_link);
    if(!VirtualProtect(browser_slot,sizeof(*browser_slot),protection,&restored))return 94;
    /* Steam loads its overlay here, before the original entry point creates
     * the graphics device. Keep direct launch and the original game AppID. */
    av_steam_startup_prepare(&steam_startup,steam_init);
    InterlockedExchange(&av_native_game_status[1],1);return 0;
}
