#include <stdio.h>
#include <stdlib.h>
#include "name_compare.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line %d\n",__LINE__);exit(1);}}while(0)
#define original compare_guard
typedef unsigned char (__attribute__((fastcall)) *Compare)(const Name *,const Name *);
static void name(Name *s,char *p,unsigned n){s->length=n;s->capacity=n<16?15:n;if(n<16)memcpy(s->data.local,p,n+1);else s->data.heap=p;}
static uint32_t rng=17;
static uint32_t random_word(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
static unsigned char xmm_before[128] __attribute__((used)),xmm_after[128] __attribute__((used));
static uint32_t padding __attribute__((used));
static uintptr_t invoke_site __attribute__((used));
static uint32_t seen[5] __attribute__((used)),before_sp __attribute__((used)),after_sp __attribute__((used));
static __attribute__((naked)) void probe(const Name *a,const Name *b){
 (void)a;(void)b;
 __asm__ volatile("pushal\n\tmov 36(%esp),%ecx\n\tmov 40(%esp),%edx\n\tmov $0x12345678,%ebx\n\tmov $0x23456789,%ebp\n\tmov $0x3456789a,%esi\n\tmov $0x456789ab,%edi\n\tsub _padding,%esp\n\tmov %esp,_before_sp\n\tmovdqu _xmm_before+0,%xmm0\n\tmovdqu _xmm_before+16,%xmm1\n\tmovdqu _xmm_before+32,%xmm2\n\tmovdqu _xmm_before+48,%xmm3\n\tmovdqu _xmm_before+64,%xmm4\n\tmovdqu _xmm_before+80,%xmm5\n\tmovdqu _xmm_before+96,%xmm6\n\tmovdqu _xmm_before+112,%xmm7\n\tcall *_invoke_site\n\tmovdqu %xmm0,_xmm_after+0\n\tmovdqu %xmm1,_xmm_after+16\n\tmovdqu %xmm2,_xmm_after+32\n\tmovdqu %xmm3,_xmm_after+48\n\tmovdqu %xmm4,_xmm_after+64\n\tmovdqu %xmm5,_xmm_after+80\n\tmovdqu %xmm6,_xmm_after+96\n\tmovdqu %xmm7,_xmm_after+112\n\tmov %eax,_seen\n\tmov %ebx,_seen+4\n\tmov %ebp,_seen+8\n\tmov %esi,_seen+12\n\tmov %edi,_seen+16\n\tmov %esp,_after_sp\n\tadd _padding,%esp\n\tpopal\n\tret");
}
int main(void){
 unsigned char *code=VirtualAlloc(NULL,sizeof(original),MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(code);memcpy(code,original,sizeof(original));DWORD old;CHECK(VirtualProtect(code,sizeof(original),PAGE_EXECUTE_READ,&old));Compare legacy=(Compare)(uintptr_t)code;
 unsigned char *image=VirtualAlloc(NULL,0x110000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
 CHECK(!av_name_compare_install((uintptr_t)image));memcpy(image+0xff980,original,sizeof(original));
 for(unsigned i=0;i<sizeof(original);i++){image[0xff980+i]^=1;CHECK(!av_name_compare_install((uintptr_t)image));image[0xff980+i]^=1;}
 CHECK(VirtualProtect(image,0x110000,PAGE_EXECUTE_READ,&old));CHECK(av_name_compare_install((uintptr_t)image));CHECK(av_name_compare_status[2]==1);
 CHECK(!av_name_compare_install((uintptr_t)image));
 MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(image+0xff980,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
 Compare optimized=(Compare)(uintptr_t)(image+0xff980);
 Name a,b;char x[512],y[512];unsigned tests=0;
 for(unsigned i=0;i<128;i++)xmm_before[i]=(unsigned char)(17+i*29);
 strcpy(x,"abc");strcpy(y,"Abd");name(&a,x,3);name(&b,y,3);
 invoke_site=(uintptr_t)legacy;probe(&a,&b);CHECK(!memcmp(xmm_before,xmm_after,128));
 invoke_site=(uintptr_t)optimized;
 for(padding=0;padding<16;padding+=4){probe(&a,&b);CHECK(!memcmp(xmm_before,xmm_after,128));
 CHECK((seen[0]&255)==1 && seen[1]==0x12345678 && seen[2]==0x23456789 && seen[3]==0x3456789a && seen[4]==0x456789ab && before_sp==after_sp);}
 padding=0;
 /* Exercise vector blocks, scalar tails, empty and early-different paths with
  * every XMM register live, as in the owned compiler-specialized callers. */
 for(unsigned variant=0;variant<5;variant++){
  unsigned length=variant==0?0:variant==1?1:variant==2?15:variant==3?32:47;
  memset(x,'a',length);memset(y,'A',length);x[length]=y[length]=0;
  if(variant==1)y[0]='B';
  if(variant==4)y[length-1]='Z';
  name(&a,x,length);name(&b,y,length);
  unsigned char expected=legacy(&a,&b);
  for(padding=0;padding<16;padding+=4){
   invoke_site=(uintptr_t)legacy;probe(&a,&b);CHECK(!memcmp(xmm_before,xmm_after,128));
   invoke_site=(uintptr_t)optimized;probe(&a,&b);CHECK(!memcmp(xmm_before,xmm_after,128));
   CHECK((seen[0]&255)==expected && seen[1]==0x12345678 && seen[2]==0x23456789 && seen[3]==0x3456789a && seen[4]==0x456789ab && before_sp==after_sp);
  }
 }
 padding=0;
 for(unsigned i=0;i<256;i++)for(unsigned j=0;j<256;j++){x[0]=(char)i;x[1]=0;y[0]=(char)j;y[1]=0;name(&a,x,1);name(&b,y,1);CHECK(legacy(&a,&b)==optimized(&a,&b));tests++;}
 for(unsigned i=0;i<200000;i++){
  unsigned n=random_word()%255,m=random_word()%255;
  for(unsigned j=0;j<n;j++)x[j]=(char)random_word();
  x[n]=0;
  for(unsigned j=0;j<m;j++)y[j]=(char)random_word();
  y[m]=0;
  if(i%3==0){m=n;memcpy(y,x,n+1);if(n)y[random_word()%n]=(char)random_word();}
  name(&a,x,n);name(&b,y,m);CHECK(legacy(&a,&b)==optimized(&a,&b));tests++;
 }
 /* Each valid long string ends immediately before an inaccessible page. */
 unsigned char *guard=VirtualAlloc(NULL,16384,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(guard);CHECK(VirtualProtect(guard+4096,4096,PAGE_NOACCESS,&old));CHECK(VirtualProtect(guard+12288,4096,PAGE_NOACCESS,&old));
 for(unsigned n=16;n<128;n++){
  char *p=(char *)guard+4096-n-1,*q=(char *)guard+12288-n-1;memset(p,'a',n);p[n]=0;memset(q,'A',n);q[n]=0;name(&a,p,n);name(&b,q,n);CHECK(legacy(&a,&b)==optimized(&a,&b));q[n-1]='B';CHECK(legacy(&a,&b)==optimized(&a,&b));tests+=2;
 }
 /* Benchmark common-prefix names and mixed early differences independently. */
 Name names[128];char data[128][96];
 for(unsigned variant=0;variant<3;variant++){
 for(unsigned i=0;i<128;i++){snprintf(data[i],96,"Character_Upgrade_Behaviour_%03u_Property",i);if(variant==1)snprintf(data[i],96,"abc_%03u",i);
 if(variant==2)snprintf(data[i],96,"%c_%03u",'A'+i%26,i);
 name(names+i,data[i],(unsigned)strlen(data[i]));}
 LARGE_INTEGER f,start,end;QueryPerformanceFrequency(&f);volatile unsigned result=0;double elapsed[2];
 for(unsigned k=0;k<2;k++){Compare fn=k?optimized:legacy;QueryPerformanceCounter(&start);for(unsigned i=0;i<4000000;i++)result+=fn(names+(i&127),names+((i*17+3)&127));QueryPerformanceCounter(&end);elapsed[k]=1000.0*(end.QuadPart-start.QuadPart)/f.QuadPart;}
 printf("variant=%u equivalence=%u legacyMs=%.3f optimizedMs=%.3f ratio=%.3f checksum=%u\n",variant,tests,elapsed[0],elapsed[1],elapsed[0]/elapsed[1],result);
 }
 CHECK(VirtualFree(image,0,MEM_RELEASE));
 CHECK(VirtualFree(guard,0,MEM_RELEASE));CHECK(VirtualFree(code,0,MEM_RELEASE));return 0;
}
