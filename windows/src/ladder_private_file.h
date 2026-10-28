#ifndef AV_LADDER_PRIVATE_FILE_H
#define AV_LADDER_PRIVATE_FILE_H
#include <windows.h>
#include <aclapi.h>
#include <stdint.h>
static int av_ladder_private_file(HANDLE file) {
    HANDLE token=NULL;uint8_t user[512];DWORD size=sizeof(user),revision=0;PSID owner=NULL;
    PACL acl=NULL;PSECURITY_DESCRIPTOR sd=NULL;SECURITY_DESCRIPTOR_CONTROL control;
    unsigned i;int ok=0;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token) ||
       !GetTokenInformation(token,TokenUser,user,sizeof(user),&size) ||
       GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
           &owner,NULL,&acl,NULL,&sd)!=ERROR_SUCCESS || !owner || !acl || !IsValidAcl(acl) ||
       !EqualSid(owner,((TOKEN_USER *)user)->User.Sid) ||
       !GetSecurityDescriptorControl(sd,&control,&revision) || !(control&SE_DACL_PROTECTED)) goto done;
    for(i=0;i<acl->AceCount;i++) {
        ACCESS_ALLOWED_ACE *ace;
        if(!GetAce(acl,i,(void **)&ace) || ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE ||
           !IsValidSid(&ace->SidStart) ||
           (!EqualSid(&ace->SidStart,((TOKEN_USER *)user)->User.Sid) &&
            !IsWellKnownSid(&ace->SidStart,WinLocalSystemSid) &&
            !IsWellKnownSid(&ace->SidStart,WinBuiltinAdministratorsSid))) goto done;
    }
    ok=acl->AceCount>0;
done:
    if(sd) LocalFree(sd);
    if(token) CloseHandle(token);
    SecureZeroMemory(user,sizeof(user));return ok;
}
#endif
