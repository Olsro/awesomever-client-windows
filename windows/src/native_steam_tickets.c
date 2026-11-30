/* AwesomEver module: collects Steam session tickets from the game's own Steam client, using the game's own callback mechanism, and hands them to the sign-in requests.
 */
#include "native_steam_tickets.h"
#include "owned_steam_library.h"
#include <stddef.h>
#define TC __attribute__((thiscall))
typedef struct Callback Callback;
typedef struct {
    void (TC *result)(Callback *,void *,unsigned char,uint64_t);
    void (TC *run)(Callback *,void *);
    int (TC *size)(Callback *);
} Vtable;
struct Callback {const Vtable *vtable;unsigned char flags,padding[3];int id;};
_Static_assert(sizeof(void *)==4&&sizeof(Callback)==12,"Owned Win32 Steam callback ABI");
_Static_assert(offsetof(Callback,flags)==4&&offsetof(Callback,id)==8,"Owned callback offsets");
typedef uint32_t (__cdecl *GetTicket)(void *,void *,int,uint32_t *);
typedef void (__cdecl *Cancel)(void *,uint32_t);
typedef unsigned char (__cdecl *LoggedOn)(void *);
typedef void (__cdecl *Register)(Callback *,int);
typedef void (__cdecl *Unregister)(Callback *);
struct AvSteamTickets {
    Callback callback;
    DWORD owner,started;
    HMODULE library;HANDLE file;void *user;
    GetTicket get;Cancel cancel;LoggedOn logged_on;Unregister unregister;
    uint64_t platform_id;
    uint32_t candidate,active,length;
    unsigned char bytes[AV_STEAM_TICKET_CAPACITY];
    int state,registered;
};
static int owner(AvSteamTickets *t){return t&&t->owner==GetCurrentThreadId();}
static void receive(Callback *cb,void *payload,int failed) {
    AvSteamTickets *t=(AvSteamTickets *)cb;uint32_t handle;int result;
    if(!owner(t)||!payload||t->state!=AV_STEAM_WAITING)return;
    memcpy(&handle,payload,4);memcpy(&result,(unsigned char *)payload+4,4);
    if(handle!=t->candidate)return;
    if(failed||result!=1) {t->state=AV_STEAM_FAILED;SecureZeroMemory(t->bytes,sizeof(t->bytes));t->length=0;}
    else t->state=AV_STEAM_READY;
}
static void TC callback_run(Callback *cb,void *payload){receive(cb,payload,0);}
static void TC callback_result(Callback *cb,void *payload,unsigned char failed,uint64_t call){(void)call;receive(cb,payload,failed);}
static int TC callback_size(Callback *cb){(void)cb;return 8;}
static const Vtable vtable={callback_result,callback_run,callback_size};
#define LOAD(variable,name) do {FARPROC p=GetProcAddress(t->library,name);if(!p)goto fail;memcpy(&(variable),&p,sizeof(variable));}while(0)
AvSteamTickets *av_steam_tickets_attach(const wchar_t *directory,HMODULE library) {
    wchar_t path[MAX_PATH],loaded[MAX_PATH];HMODULE retained=NULL;
    if(!library||!owned_steam_library_path(directory,path))return NULL;
    DWORD n=GetModuleFileNameW(library,loaded,MAX_PATH);
    if(!n||n>=MAX_PATH||_wcsicmp(path,loaded))return NULL;
    HANDLE file=owned_steam_library_lock(path);if(file==INVALID_HANDLE_VALUE)return NULL;
    if(!GetModuleHandleExW(0,path,&retained)||retained!=library){if(retained)FreeLibrary(retained);CloseHandle(file);return NULL;}
    AvSteamTickets *t=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*t));
    if(!t){FreeLibrary(retained);CloseHandle(file);return NULL;}
    t->owner=GetCurrentThreadId();t->library=retained;t->file=file;
    t->callback.vtable=&vtable;t->callback.id=163;
    void *(__cdecl *client)(void);int (__cdecl *pipe)(void),(__cdecl *user_handle)(void);
    void *(__cdecl *get_user)(void *,int,int,const char *);
    void *(__cdecl *get_utils)(void *,int,const char *);
    uint32_t (__cdecl *app_id)(void *);uint64_t (__cdecl *steam_id)(void *);Register register_callback;
    LOAD(client,"SteamClient");LOAD(pipe,"SteamAPI_GetHSteamPipe");LOAD(user_handle,"SteamAPI_GetHSteamUser");
    LOAD(get_user,"SteamAPI_ISteamClient_GetISteamUser");LOAD(get_utils,"SteamAPI_ISteamClient_GetISteamUtils");
    LOAD(app_id,"SteamAPI_ISteamUtils_GetAppID");LOAD(steam_id,"SteamAPI_ISteamUser_GetSteamID");
    LOAD(t->get,"SteamAPI_ISteamUser_GetAuthSessionTicket");LOAD(t->cancel,"SteamAPI_ISteamUser_CancelAuthTicket");
    LOAD(t->logged_on,"SteamAPI_ISteamUser_BLoggedOn");LOAD(register_callback,"SteamAPI_RegisterCallback");
    LOAD(t->unregister,"SteamAPI_UnregisterCallback");
    void *c=client();int p=pipe(),u=user_handle();if(!c||!p||!u)goto fail;
    t->user=get_user(c,u,p,"SteamUser019");void *utils=get_utils(c,p,"SteamUtils008");
    if(!t->user||!utils||app_id(utils)!=204300||!t->logged_on(t->user))goto fail;
    t->platform_id=steam_id(t->user);if(!t->platform_id)goto fail;
    register_callback(&t->callback,163);t->registered=1;return t;
fail:
    av_steam_tickets_detach(t);return NULL;
}
#undef LOAD
int av_steam_tickets_begin(AvSteamTickets *t) {
    if(!owner(t)||t->state!=AV_STEAM_IDLE||!t->logged_on(t->user))return 0;
    t->length=0;SecureZeroMemory(t->bytes,sizeof(t->bytes));t->started=GetTickCount();
    t->candidate=t->get(t->user,t->bytes,sizeof(t->bytes),&t->length);
    if(!t->candidate||t->candidate==t->active||t->length<32||t->length>sizeof(t->bytes)) {
        if(t->candidate==t->active)t->candidate=0; /* Never cancel the active ticket on malformed reuse. */
        t->state=AV_STEAM_FAILED;t->length=0;SecureZeroMemory(t->bytes,sizeof(t->bytes));return 0;
    }
    t->state=AV_STEAM_WAITING;return 1;
}
int av_steam_tickets_poll(AvSteamTickets *t) {
    if(!owner(t))return AV_STEAM_FAILED;
    if(t->state==AV_STEAM_WAITING&&GetTickCount()-t->started>=15000) {
        t->state=AV_STEAM_FAILED;t->length=0;SecureZeroMemory(t->bytes,sizeof(t->bytes));
    }
    return t->state;
}
int av_steam_tickets_copy(AvSteamTickets *t,unsigned char out[AV_STEAM_TICKET_CAPACITY],uint32_t *length) {
    if(length)*length=0;
    if(out)SecureZeroMemory(out,AV_STEAM_TICKET_CAPACITY);
    if(!out||!length||av_steam_tickets_poll(t)!=AV_STEAM_READY)return 0;
    memcpy(out,t->bytes,t->length);*length=t->length;return 1;
}
int av_steam_tickets_decide(AvSteamTickets *t,int accepted) {
    if(!owner(t)||(accepted!=0&&accepted!=1)||t->state==AV_STEAM_IDLE)return 0;
    if(accepted&&(av_steam_tickets_poll(t)!=AV_STEAM_READY||!t->candidate))return 0;
    uint32_t previous=t->active;
    if(accepted)t->active=t->candidate;
    else if(t->candidate)t->cancel(t->user,t->candidate);
    t->candidate=0;t->length=0;t->state=AV_STEAM_IDLE;SecureZeroMemory(t->bytes,sizeof(t->bytes));
    if(accepted&&previous)t->cancel(t->user,previous);
    return 1;
}
uint64_t av_steam_tickets_platform_id(AvSteamTickets *t){return owner(t)?t->platform_id:0;}
int av_steam_tickets_detach(AvSteamTickets *t) {
    if(!t)return 1;
    if(!owner(t))return 0;
    if(t->registered)t->unregister(&t->callback);
    if(t->candidate)t->cancel(t->user,t->candidate);
    if(t->active)t->cancel(t->user,t->active);
    HMODULE library=t->library;HANDLE file=t->file;
    SecureZeroMemory(t,sizeof(*t));HeapFree(GetProcessHeap(),0,t);
    if(library)FreeLibrary(library);
    if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
    return 1;
}
