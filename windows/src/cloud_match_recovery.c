/* AwesomEver module: ignores the connection-loss timeout only for the room of the match you are currently playing, so a brief network drop does not abort it.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Owned 3280710 room-listener thunk. Only the known WebSocket timeout call
 * site may be ignored, and only for the manager of the current online world.
 * No transport state, Steam lease, certificate, room or P2P timer is changed. */
#include "cloud_match_recovery.h"
#include <windows.h>
#include <string.h>
#if !defined(__i386__)
#error This adapter requires the owned Windows x86 client.
#endif
static uintptr_t game_image;
#define THUNK_RVA 0x31d650u
#define TIMEOUT_RETURN_RVA 0x3236dcu
#define FATAL_RVA 0x1de750u
static const unsigned char thunk[]={0x8b,0x49,0x18,0xe9,0xf8,0x10,0xec,0xff};

/* Callback runs on the native update thread. Unknown/null/unreadable layouts
 * take the original path. Bound every vector and do not follow arbitrary data. */
static int read_value(uintptr_t address,void *out,size_t size) {
    MEMORY_BASIC_INFORMATION region;
    if(!address || size>4096 || address>UINTPTR_MAX-size ||
       !VirtualQuery((void *)address,&region,sizeof(region)) ||
       region.State!=MEM_COMMIT || (region.Protect&(PAGE_GUARD|PAGE_NOACCESS)) ||
       !(region.Protect&(PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|
                         PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)) ||
       address+size>(uintptr_t)region.BaseAddress+region.RegionSize)return 0;
    memcpy(out,(void *)address,size);return 1;
}
static uintptr_t pointer(uintptr_t address) {
    uint32_t value=0;return read_value(address,&value,4)?value:0;
}
static int typed(uintptr_t address,uint32_t vtable) {
    return address && pointer(address)==game_image+vtable;
}
static int byte_is(uintptr_t address,unsigned char expected) {
    unsigned char value;return read_value(address,&value,1)&&value==expected;
}
static int running_match(uintptr_t listener) {
    uintptr_t singleton,cloud,manager,handler,frame,world,session,descriptor,room,begin,end;
    uint64_t session_id=0,room_id=0;
    if(!typed(listener,0xb626c8))return 0;
    singleton=pointer(game_image+0xccf830);if(!singleton)return 0;
    cloud=pointer(singleton+8);if(!cloud)return 0;
    manager=pointer(cloud+0x10);if(!manager)return 0;
    handler=pointer(listener+0x18);if(!handler || pointer(handler+8)!=manager)return 0;
    if(pointer(manager+0x38)!=1)return 0;
    frame=pointer(game_image+0xccf800);if(!frame)return 0;
    frame=pointer(frame);if(!typed(frame,0xbac904))return 0;
    world=pointer(frame+0xcc);if(!typed(world,0xbac840))return 0;
    if(!byte_is(world+0x20,1) || !byte_is(world+0x17,0) ||
       pointer(world+0x10c)!=2 || pointer(world+0x1c))return 0;
    session=pointer(world+0x40);if(!typed(session,0xb56430))return 0;
    descriptor=pointer(world+0x38);if(!descriptor)return 0;
    room=pointer(descriptor+0xc);if(!typed(room,0xb619a8))return 0;
    if(pointer(session+0x2c)!=room || pointer(room+0x448)!=3)return 0;
    if(!read_value(session+8,&session_id,8) || !read_value(room+0x68,&room_id,8) ||
       !session_id || session_id>INT64_MAX || session_id!=room_id)return 0;
    begin=pointer(manager);end=pointer(manager+4);
    if(!begin || end<begin || end-begin>8*4 || (end-begin)%4)return 0;
    for(uintptr_t current=begin;current<end;current+=4) {
        uintptr_t wrapper=pointer(current);
        if(wrapper && pointer(wrapper+4)==room)return 1;
    }
    return 0;
}
static void __attribute__((fastcall,noinline)) timeout_listener(void *self,void *unused) {
    DWORD last_error=GetLastError();(void)unused;
    int preserve=(uintptr_t)__builtin_return_address(0)==game_image+TIMEOUT_RETURN_RVA &&
                 running_match((uintptr_t)self);
    SetLastError(last_error);
    if(!preserve) {
        /* Exact original thunk semantics for every other caller and context. */
        void *handler=*(void **)((unsigned char *)self+0x18);
        ((void (__attribute__((thiscall)) *)(void *))(game_image+FATAL_RVA))(handler);
    }
}
int av_cloud_match_recovery_install(uintptr_t image) {
    unsigned char *target=(unsigned char *)(image+THUNK_RVA),patch[sizeof(thunk)]={0xe9,0,0,0,0,0x90,0x90,0x90};
    uint32_t relative=(uint32_t)(uintptr_t)timeout_listener-(uint32_t)(uintptr_t)(target+5);
    DWORD protection,restored;
    if(memcmp(target,thunk,sizeof(thunk)))return 0;
    memcpy(patch+1,&relative,4);
    if(!VirtualProtect(target,sizeof(thunk),PAGE_EXECUTE_READWRITE,&protection))return 0;
    game_image=image;memcpy(target,patch,sizeof(patch));
    if(!FlushInstructionCache(GetCurrentProcess(),target,sizeof(patch)) ||
       !VirtualProtect(target,sizeof(thunk),protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),73);ExitProcess(73);
    }
    return 1;
}
