/* AwesomEver module: stops the game from re-asking Steam for achievements every single frame (a visible stutter), until Steam reports something actually changed.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710: the legacy cosmetic import retries missing Steam achievements
 * every frame. Cache only its three read sites, including failed reads, until
 * Steam reports new stats/achievements. Timed polling recreates a visible hitch.
 * Preserve return values and outputs; reset on SDK/account lifecycle changes.
 * Other threads bypass this frame-thread cache. */
#include "achievement_cache.h"
#include <windows.h>
#include <string.h>
#include <stddef.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
typedef struct {
    void *stats;
    unsigned char kind,valid,result,achieved;
    uint32_t unlocked;
    char name[64];
} Entry;
static Entry entries[16];
static DWORD owner;
static int installed;
static uint64_t platform;
__declspec(dllexport) volatile LONG av_achievement_cache_status[6]={1};
void av_achievement_cache_reset(void) {
    memset(entries,0,sizeof(entries));owner=0;
    InterlockedIncrement(&av_achievement_cache_status[4]);
}
void av_achievement_cache_user(uint64_t id) {
    if(platform!=id){platform=id;av_achievement_cache_reset();}
}
#define TC __attribute__((thiscall))
typedef struct Callback Callback;
#pragma pack(push,8)
typedef struct {uint64_t game;int32_t result;uint64_t user;} StatsReceived;
typedef struct {uint64_t game;unsigned char group;char name[128];uint32_t current,maximum;} AchievementStored;
#pragma pack(pop)
_Static_assert(sizeof(StatsReceived)==24&&offsetof(StatsReceived,user)==16,"Steam Windows stats callback layout");
_Static_assert(sizeof(AchievementStored)==152&&offsetof(AchievementStored,name)==9,"Steam Windows achievement callback layout");
typedef struct {
    void (TC *result)(Callback *,void *,unsigned char,uint64_t);
    void (TC *run)(Callback *,void *);
    int (TC *size)(Callback *);
} CallbackVtable;
struct Callback {const CallbackVtable *vtable;unsigned char flags,padding[3];int id;};
_Static_assert(sizeof(Callback)==12,"Owned Win32 Steam callback ABI");
static void (__cdecl *unregister_callback)(Callback *);
static int registered;
static void receive(Callback *cb,const void *payload,int failed) {
    if(!payload||failed)return;
    const unsigned char *data=payload;uint64_t game,user;
    if(cb->id==1108) {
        memcpy(&user,data,8);if(!platform||user==platform)av_achievement_cache_reset();return;
    }
    memcpy(&game,data,8);if((uint32_t)game!=204300)return;
    if(cb->id==1101) {
        /* Windows Steam callbacks use pack(8), including the Win32 SDK. */
        memcpy(&user,data+16,8);if(!platform||user==platform)av_achievement_cache_reset();
    } else if(cb->id==1103) {
        /* Win32 packed UserAchievementStored_t: game[8], group[1], name[128]. */
        size_t n=0;while(n<128&&data[9+n])n++;
        if(n>=64)return;
        for(unsigned i=0;i<16;i++)if(entries[i].valid&&!strcmp(entries[i].name,(const char *)data+9))entries[i].valid=0;
    }
}
static void TC callback_run(Callback *cb,void *payload){receive(cb,payload,0);}
static void TC callback_result(Callback *cb,void *payload,unsigned char failed,uint64_t call){(void)call;receive(cb,payload,failed);}
static int TC callback_size(Callback *cb){return cb->id==1101?24:cb->id==1103?152:8;}
static const CallbackVtable callback_vtable={callback_result,callback_run,callback_size};
static Callback callbacks[3]={{&callback_vtable,0,{0},1101},{&callback_vtable,0,{0},1103},{&callback_vtable,0,{0},1108}};
int av_achievement_cache_start(uintptr_t steam_library) {
    if(registered)return 1;
    void (__cdecl *register_callback)(Callback *,int);
    FARPROC reg=GetProcAddress((HMODULE)steam_library,"SteamAPI_RegisterCallback");
    FARPROC unreg=GetProcAddress((HMODULE)steam_library,"SteamAPI_UnregisterCallback");
    if(!reg||!unreg)return 0;
    memcpy(&register_callback,&reg,sizeof(reg));memcpy(&unregister_callback,&unreg,sizeof(unreg));
    platform=0;av_achievement_cache_reset();
    for(unsigned i=0;i<3;i++)register_callback(callbacks+i,callbacks[i].id);
    registered=1;return 1;
}
void av_achievement_cache_stop(void) {
    if(registered)for(unsigned i=0;i<3;i++)unregister_callback(callbacks+i);
    registered=0;platform=0;av_achievement_cache_reset();
}
static unsigned char read_achievement(void *stats,const char *name,unsigned char *achieved,uint32_t *unlocked) {
    DWORD thread=GetCurrentThreadId();
    unsigned char kind=unlocked!=NULL;Entry *slot=NULL;
    if(!owner)owner=thread;
    size_t length=0;while(length<64&&name[length])length++;
    if(owner==thread&&length<64) {
        for(unsigned i=0;i<16;i++) {
            Entry *e=entries+i;
            if(e->valid&&e->stats==stats&&e->kind==kind&&!strcmp(e->name,name)) {
                *achieved=e->achieved;if(unlocked)*unlocked=e->unlocked;
                InterlockedIncrement(&av_achievement_cache_status[1]);return e->result;
            }
            if(!slot&&!e->valid)slot=e;
        }
    }
    uintptr_t *vtable=*(uintptr_t **)stats;unsigned char result;
    if(unlocked) {
        unsigned char (__attribute__((thiscall)) *get)(void *,const char *,unsigned char *,uint32_t *);
        memcpy(&get,vtable+9,sizeof(get));result=get(stats,name,achieved,unlocked);
    } else {
        unsigned char (__attribute__((thiscall)) *get)(void *,const char *,unsigned char *);
        memcpy(&get,vtable+6,sizeof(get));result=get(stats,name,achieved);
    }
    InterlockedIncrement(&av_achievement_cache_status[2]);
    if(!result)InterlockedIncrement(&av_achievement_cache_status[3]);
    if(slot) {
        slot->stats=stats;slot->kind=kind;slot->result=result;
        slot->achieved=*achieved;slot->unlocked=unlocked?*unlocked:0;
        memcpy(slot->name,name,length+1);slot->valid=1;
    }
    return result;
}
static unsigned char __attribute__((thiscall)) achievement(void *stats,const char *name,unsigned char *achieved) {
    return read_achievement(stats,name,achieved,NULL);
}
__attribute__((noinline,used,thiscall)) unsigned char av_achievement_unlock(void *stats,const char *name,unsigned char *achieved,uint32_t *unlocked) {
    return read_achievement(stats,name,achieved,unlocked);
}
static __attribute__((naked)) void unlock_site(void) {
    /* Replaces the original mov ecx,ebx; call [eax+0x24]. */
    __asm__ volatile("mov %ebx,%ecx\n\tjmp _av_achievement_unlock");
}
static int retarget(unsigned char *site,uintptr_t target) {
    DWORD protection,restored;unsigned char call[5]={0xe8};
    uint32_t relative=(uint32_t)target-(uint32_t)(uintptr_t)site-5;memcpy(call+1,&relative,4);
    if(!VirtualProtect(site,5,PAGE_EXECUTE_READWRITE,&protection))return 0;
    memcpy(site,call,5);
    if(!FlushInstructionCache(GetCurrentProcess(),site,5)||!VirtualProtect(site,5,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),96);ExitProcess(96);
    }
    return 1;
}
int av_achievement_cache_install(uintptr_t image) {
    static const unsigned char get[]={0x8b,0x40,0x18,0xff,0xd0};
    static const unsigned char unlock[]={0x8b,0xcb,0xff,0x50,0x24};
    if(installed||memcmp((void *)(image+0xf656f),get,5)||memcmp((void *)(image+0xf65b7),get,5)||
       memcmp((void *)(image+0xf6a53),unlock,5))return 0;
    if(!retarget((unsigned char *)(image+0xf656f),(uintptr_t)achievement)||
       !retarget((unsigned char *)(image+0xf65b7),(uintptr_t)achievement)||
       !retarget((unsigned char *)(image+0xf6a53),(uintptr_t)unlock_site)) {
        TerminateProcess(GetCurrentProcess(),96);ExitProcess(96);
    }
    installed=1;InterlockedExchange(&av_achievement_cache_status[5],1);return 1;
}
