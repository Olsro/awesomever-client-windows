/* AwesomEver module: installs all the HTTPS changes of this patch into the game before the game starts; it refuses to install twice.
 * It verifies the original game bytes before changing anything; on any mismatch that change is skipped and the game keeps its
 * original behaviour.
 */
/* Authenticated transport adapter for the owned 3280710 client. Install before its
 * entry point starts; refuse an already-created context. No DllMain work. */
#include "tls_context.h"
#include "tls_handshake.h"
#include "tls_memory_owned.h"
#include "tls_image_guard.h"
#include "tls_clock.h"
#include "ws_recovery.h"
#include "cloud_match_recovery.h"
#include "replay_recovery.h"
#include <windows.h>
#include <wincrypt.h>
#include <string.h>
#if !defined(__i386__)
#error This DLL is a Windows x86 client artifact, never a server dependency.
#endif
#define CALL_RVA 0x308e92u
#define CTOR_RVA 0x81de00u
static uintptr_t image;
static char certificate_path[MAX_PATH],key_path[MAX_PATH];
static HANDLE certificate_file=INVALID_HANDLE_VALUE,key_file=INVALID_HANDLE_VALUE;
static volatile LONG installed;
static AvTlsHandshakeApi handshake_api;
static AvTlsMemoryBinding memory_binding;
static AvTlsTrustBinding trust_binding;
static char embedded_authority[AV_TLS_PEM_CAPACITY];
static int memory_mode;
static int allowed_image(HMODULE module) {
    WCHAR path[MAX_PATH];DWORD n=GetModuleFileNameW(module,path,MAX_PATH);HANDLE file;
    if(!n||n>=MAX_PATH)return 0;
    file=av_tls_verified_game(path,NULL);
    if(file==INVALID_HANDLE_VALUE)return 0;
    CloseHandle(file);return 1;
}

static HANDLE credential(const char *path,const char *prefix,DWORD maximum) {
    DWORD attributes=GetFileAttributesA(path),read=0;LARGE_INTEGER size;char head[64];HANDLE file;
    if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return INVALID_HANDLE_VALUE;
    file=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE)return file;
    if(!GetFileSizeEx(file,&size) || size.QuadPart<64 || size.QuadPart>maximum ||
       !ReadFile(file,head,sizeof(head),&read,NULL) || read<strlen(prefix) || memcmp(head,prefix,strlen(prefix))) {
        CloseHandle(file);return INVALID_HANDLE_VALUE;
    }
    SecureZeroMemory(head,sizeof(head));return file;
}
static int paths(void) {
    char root[MAX_PATH],trust[MAX_PATH];DWORD n,i,attributes;
    n=GetEnvironmentVariableA("AWESOMEVER_NATIVE_CLIENT_DIRECTORY",root,sizeof(root));
    if(n<3 || n>MAX_PATH-20 || root[1]!=':' || root[2]!='\\')return 0;
    for(i=0;i<n;i++)if((unsigned char)root[i]<32 || (unsigned char)root[i]>126 || root[i]=='/' || (i!=1 && root[i]==':'))return 0;
    if(strstr(root,"..") || root[n-1]=='\\')return 0;
    attributes=GetFileAttributesA(root);
    if(attributes==INVALID_FILE_ATTRIBUTES || !(attributes&FILE_ATTRIBUTE_DIRECTORY) || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))return 0;
    n=GetEnvironmentVariableA("SSL_CERT_FILE",trust,sizeof(trust));
    if(n<3 || n>=MAX_PATH || trust[1]!=':' || trust[2]!='\\')return 0;
    attributes=GetFileAttributesA(trust);
    if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return 0;
    strcpy(certificate_path,root);strcat(certificate_path,"\\client.crt");
    strcpy(key_path,root);strcat(key_path,"\\client.key");
    certificate_file=credential(certificate_path,"-----BEGIN CERTIFICATE-----",16384);
    key_file=credential(key_path,"-----BEGIN PRIVATE KEY-----",8192);
    return certificate_file!=INVALID_HANDLE_VALUE && key_file!=INVALID_HANDLE_VALUE;
}
static void close_credentials(void) {
    if(certificate_file!=INVALID_HANDLE_VALUE)CloseHandle(certificate_file);
    if(key_file!=INVALID_HANDLE_VALUE)CloseHandle(key_file);
    certificate_file=key_file=INVALID_HANDLE_VALUE;
}
static int select_credentials(void *ssl,void *argument) {
    HANDLE leaf,key;int accepted;(void)argument;
    /* Separate local handles per handshake; multiple connections must never
     * race through the install-time global credential handles. */
    leaf=credential(certificate_path,"-----BEGIN CERTIFICATE-----",16384);
    key=credential(key_path,"-----BEGIN PRIVATE KEY-----",8192);
    if(leaf==INVALID_HANDLE_VALUE||key==INVALID_HANDLE_VALUE)accepted=0;
    else accepted=av_tls_handshake_credentials(ssl,certificate_path,key_path,&handshake_api);
    if(leaf!=INVALID_HANDLE_VALUE)CloseHandle(leaf);
    if(key!=INVALID_HANDLE_VALUE)CloseHandle(key);
    return accepted;
}
static void *__attribute__((fastcall)) construct(void *self,void *unused,
    uint32_t usage,const void *private_key,const void *certificate,const void *authority,
    uint32_t verification,uint32_t depth,uint32_t default_authorities,const void *ciphers) {
    AvTlsParameters p={usage,private_key,certificate,authority,verification,depth,default_authorities,ciphers};
    void *result=NULL;int status;(void)unused;
    if(memory_mode==2) {
        status=av_tls_construct_trusted_callback(self,&p,(AvTlsConstructor)(image+CTOR_RVA),
            (AvTlsSetVerify)(image+0x8c6870),(uintptr_t)av_tls_verify_time,av_tls_trust_install,&trust_binding,
            (uintptr_t)av_tls_memory_select,(uintptr_t)&memory_binding,&result);
    } else if(memory_mode) {
        status=av_tls_construct_callback(self,&p,(AvTlsConstructor)(image+CTOR_RVA),
            (AvTlsSetVerify)(image+0x8c6870),(uintptr_t)av_tls_memory_select,(uintptr_t)&memory_binding,&result);
    } else status=av_tls_construct(self,&p,(AvTlsConstructor)(image+CTOR_RVA),
        (AvTlsCertificateFile)(image+0x8c9bc0),(AvTlsPrivateKeyFile)(image+0x8c9a20),
        (AvTlsSetVerify)(image+0x8c6870),
        certificate_path,key_path,&result);
    if(status==AV_TLS_OK&&!memory_mode) {
        uint32_t context;memcpy(&context,(char *)result+16,4);
        status=av_tls_bind_certificate_callback((void *)(uintptr_t)context,(uintptr_t)select_credentials,0);
    }
    close_credentials();
    /* Never continue with an anonymous/partially configured TLS context. */
    if(status!=AV_TLS_OK) {TerminateProcess(GetCurrentProcess(),73);ExitProcess(73);}
    return result;
}
static DWORD install(AvTlsCredentialSource source,void *source_context,const char *authority,size_t authority_length) {
    HMODULE module=GetModuleHandleW(NULL);BYTE *call,patch[5];DWORD protection,restored;
    uint32_t relative,current,global;const BYTE ctor_prefix[5]={0x55,0x8b,0xec,0x6a,0xff};
    const BYTE file_prefix[5]={0xb8,0x04,0,0,0};
    const BYTE verify_prefix[8]={0x8b,0x4c,0x24,0x04,0x8b,0x44,0x24,0x08};
    if(InterlockedCompareExchange(&installed,1,0)!=0)return 20;
    if(!allowed_image(module))return 21;
    image=(uintptr_t)module;
    memcpy(&global,(void *)(image+0xcd207c),4);
    if(global)return 22;
    call=(BYTE *)(image+CALL_RVA);
    memcpy(&current,call+1,4);
    if(call[0]!=0xe8 || current!=CTOR_RVA-CALL_RVA-5 ||
       memcmp((void *)(image+CTOR_RVA),ctor_prefix,5) ||
       memcmp((void *)(image+0x8c9bc0),file_prefix,5) ||
       memcmp((void *)(image+0x8c9a20),file_prefix,5) ||
       memcmp((void *)(image+0x8c6870),verify_prefix,8))return 23;
    /* Unrelocated instruction prefixes plus the whole owned-image hash pin
     * every native operation. Absolute data addresses may be relocated. */
    static const struct {uint32_t rva;BYTE bytes[8];unsigned length;} ops[]={
        {0x8c9d50,{0x83,0x7c,0x24,0x08,0,0x75,0x1e},7},
        {0x8c9dc0,{0x83,0x7c,0x24,0x08,0,0x75,0x1b},7},
        {0x8f2490,{0xb8},1},{0x8f2a80,{0x56,0x6a,0x46},3},
        {0x8f26e0,{0x56,0x8b,0x74,0x24,0x08,0x85,0xf6,0x75},8},
        {0x8f4eb0,{0xb8,0x18,0x04,0,0},5},
        {0x9006b0,{0xff,0x74,0x24,0x10,0xff,0x74,0x24,0x10},8},
        {0x8f27a0,{0x56,0x8b,0x74,0x24,0x08,0x85,0xf6,0x75},8},
        {0x8f69b0,{0x68},1},{0x8fb1e0,{0x56,0x8b,0x74,0x24,0x08,0x85,0xf6,0x74},8},
        /* X509_STORE_CTX_get_current_cert/get_error: offsets used by tls_clock.c. */
        {0x8ef310,{0x8b,0x44,0x24,0x04,0x8b,0x40,0x68,0xc3},8},
        {0x8ef320,{0x8b,0x44,0x24,0x04,0x8b,0x40,0x64,0xc3},8}
    };
    for(unsigned i=0;i<sizeof(ops)/sizeof(*ops);i++)if(memcmp((void *)(image+ops[i].rva),ops[i].bytes,ops[i].length))return 23;
    handshake_api=(AvTlsHandshakeApi){
        (void *(*)(void))(image+0x8f2490),(void *(*)(void *))(image+0x8f2a80),
        (long (*)(void *,int,long,void *))(image+0x8f26e0),(int (*)(void *))(image+0x8f27a0),
        (void *(*)(void *,void **,void *,void *))(image+0x9006b0),
        (void *(*)(void *,void **,void *,void *))(image+0x8f4eb0),
        (void (*)(void *))(image+0x8f69b0),(void (*)(void *))(image+0x8fb1e0),
        (int (*)(void *,void *))(image+0x8c9dc0),(int (*)(void *,void *))(image+0x8c9d50)};
    if(source) {
        if(!av_tls_memory_owned_api(module,&memory_binding.api))return 29;
        memory_binding.source=source;memory_binding.source_context=source_context;memory_mode=1;
        if(authority) {
            if(!authority_length||authority_length>=sizeof(embedded_authority)||
               memchr(authority,0,authority_length)||!av_tls_trust_owned_api(module,&trust_binding.api))return 31;
            memcpy(embedded_authority,authority,authority_length);
            trust_binding.pem=embedded_authority;trust_binding.length=authority_length;memory_mode=2;
        }
    } else if(!paths()) {close_credentials();return 24;}
    if(!av_ws_recovery_install(image)) {close_credentials();return 26;}
    if(!av_cloud_match_recovery_install(image)) {close_credentials();return 27;}
    if(!av_replay_recovery_install(image)) {close_credentials();return 28;}
    patch[0]=0xe8;relative=(uint32_t)(uintptr_t)construct-(uint32_t)(uintptr_t)call-5;
    memcpy(patch+1,&relative,4);
    if(!VirtualProtect(call,5,PAGE_EXECUTE_READWRITE,&protection)) {close_credentials();return 25;}
    memcpy(call,patch,5);
    if(!FlushInstructionCache(GetCurrentProcess(),call,5) || !VirtualProtect(call,5,protection,&restored)) {
        TerminateProcess(GetCurrentProcess(),73);ExitProcess(73);
    }
    return 0;
}
__declspec(dllexport) DWORD WINAPI av_native_tls_install(LPVOID ignored) {
    (void)ignored;return install(NULL,NULL,NULL,0);
}
/* Called inside the verified game before its TLS context exists. The source
 * and context remain alive until all game TLS consumers have stopped. Trust
 * configuration is unchanged; source provides only the client identity. */
__declspec(dllexport) DWORD WINAPI av_native_tls_install_provider(LPVOID pointer) {
    AvTlsMemoryBinding *binding=pointer;
    if(!binding||!binding->source)return 30;
    return install(binding->source,binding->source_context,NULL,0);
}
__declspec(dllexport) DWORD WINAPI av_native_tls_install_trusted_provider(LPVOID pointer) {
    AvTlsTrustedProvider *binding=pointer;
    if(!binding||!binding->credentials.source||!binding->authority)return 30;
    return install(binding->credentials.source,binding->credentials.source_context,
        binding->authority,binding->authority_length);
}
