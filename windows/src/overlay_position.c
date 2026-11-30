/* AwesomEver module: forwards the Steam overlay position only when it actually changed, instead of every frame.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Experimental: live performance acceptance pending with startup migration guard. */
/* Owned 3280710: only the frame-loop SteamUtils notification-position setter.
 * Forward changes immediately, suppress identical settings until SDK/connection
 * invalidation. No timer or deferred calls; Steam callbacks still run each frame. */
#include "overlay_position.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error Owned Windows x86 client required.
#endif
#define TC __attribute__((thiscall))
typedef void (TC *Setter)(void *,int);
static volatile LONG generation,owner;
static LONG cached_generation;
static void *cached_utils;
static Setter cached_setter;
static int cached_position,valid,installed,registered;
static uintptr_t resume __attribute__((used));
__declspec(dllexport) volatile LONG av_overlay_position_status[4]={1};
void av_overlay_position_reset(void){InterlockedIncrement(&generation);}
__attribute__((used,noinline)) void TC av_overlay_set_position(void *utils,int position) {
    Setter setter;memcpy(&setter,*(uintptr_t **)utils+10,sizeof(setter));
    LONG thread=(LONG)GetCurrentThreadId();
    LONG previous=InterlockedCompareExchange(&owner,thread,0);
    if(previous&&previous!=thread){setter(utils,position);av_overlay_position_reset();return;}
    LONG epoch=InterlockedCompareExchange(&generation,0,0);
    if(valid&&cached_generation==epoch&&cached_utils==utils&&cached_setter==setter&&cached_position==position){
        InterlockedIncrement(&av_overlay_position_status[1]);return;
    }
    setter(utils,position);
    cached_utils=utils;cached_setter=setter;cached_position=position;cached_generation=epoch;valid=1;
    InterlockedIncrement(&av_overlay_position_status[2]);
}
static __attribute__((naked,used)) void position_site(void) {
    /* Original state flag at EAX+20, SteamUtils in ECX. Preserve the native
     * branch target at +4813dd and its ESI/EBP epilogue. */
    __asm__ volatile("mov 0x20(%eax),%eax\n\tneg %eax\n\tsbb %eax,%eax\n\tadd $2,%eax\n\tpush %eax\n\tcall _av_overlay_set_position\n\tjmp *_resume");
}
typedef struct Callback Callback;
typedef struct {void (TC *result)(Callback *,void *,unsigned char,uint64_t);void (TC *run)(Callback *,void *);int (TC *size)(Callback *);} Vtable;
struct Callback {const Vtable *vtable;unsigned char flags,padding[3];int id;};
_Static_assert(sizeof(Callback)==12,"Steam x86 callback ABI");
static void TC receive(Callback *cb,void *data){(void)cb;(void)data;av_overlay_position_reset();}
static void TC result(Callback *cb,void *data,unsigned char failed,uint64_t call){(void)call;if(!failed)receive(cb,data);}
static int TC size(Callback *cb){return cb->id==101?1:4;}
static const Vtable vtable={result,receive,size};
static Callback callbacks[2]={{&vtable,0,{0},101},{&vtable,0,{0},103}};
static void (__cdecl *unregister_callback)(Callback *);
int av_overlay_position_start(uintptr_t library) {
    if(registered)return 1;
    void (__cdecl *reg)(Callback *,int);
    FARPROC a=GetProcAddress((HMODULE)library,"SteamAPI_RegisterCallback"),b=GetProcAddress((HMODULE)library,"SteamAPI_UnregisterCallback");
    if(!a||!b)return 0;
    memcpy(&reg,&a,sizeof(reg));memcpy(&unregister_callback,&b,sizeof(unregister_callback));
    av_overlay_position_reset();for(unsigned i=0;i<2;i++)reg(callbacks+i,callbacks[i].id);
    registered=1;return 1;
}
void av_overlay_position_stop(void){
    if(registered)for(unsigned i=0;i<2;i++)unregister_callback(callbacks+i);
    registered=0;av_overlay_position_reset();InterlockedExchange(&owner,0);
}
static const unsigned char expected[]={0x8b,0x16,0x8b,0xce,0x8b,0x40,0x20,0xf7,0xd8,0x1b,0xc0,0x83,0xc0,0x02,0x50,0xff,0x52,0x28,0x5e,0x8b,0xe5,0x5d,0xc3};
int av_overlay_position_install(uintptr_t image) {
    unsigned char *site=(unsigned char *)(image+0x4813cf);
    if(installed||memcmp((void *)(image+0x4813cb),expected,sizeof(expected)))return 0;
    unsigned char patch[14];memset(patch,0x90,sizeof(patch));patch[0]=0xe9;
    uint32_t relative=(uint32_t)(uintptr_t)position_site-(uint32_t)(uintptr_t)site-5;memcpy(patch+1,&relative,4);
    DWORD old,restored;if(!VirtualProtect(site,sizeof(patch),PAGE_EXECUTE_READWRITE,&old))return 0;
    resume=image+0x4813dd;memcpy(site,patch,sizeof(patch));
    if(!FlushInstructionCache(GetCurrentProcess(),site,sizeof(patch))||!VirtualProtect(site,sizeof(patch),old,&restored)){
        TerminateProcess(GetCurrentProcess(),100);ExitProcess(100);
    }
    installed=1;InterlockedExchange(&av_overlay_position_status[3],1);return 1;
}
