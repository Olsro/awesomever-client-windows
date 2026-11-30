#ifndef AWESOMEVER_CODE_LIFETIME_H
#define AWESOMEVER_CODE_LIFETIME_H
#include <windows.h>
#include <stdint.h>
/* The memory launcher owns one private allocation until process exit. It is
 * never registered as a Windows module and must not be passed to FreeLibrary. */
#ifdef AV_MEMORY_LAUNCH
int av_memory_code_register(const void *context);
int av_memory_code_pin(uintptr_t address,HMODULE *module);
#else
static inline int av_memory_code_register(const void *context) { return context==NULL; }
static inline int av_memory_code_pin(uintptr_t address,HMODULE *module) {
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCWSTR)address,module)!=0;
}
#endif
#endif
