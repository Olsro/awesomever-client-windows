#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "upgrade_lookup.c"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Failed line%d\n",__LINE__);exit(1);}}while(0)
static void *original_code __attribute__((used));
static __attribute__((naked)) uint32_t reference(void *owner,const UpgradeName *key){
 (void)owner;(void)key;
 __asm__ volatile("push %ebp\n\tmov %esp,%ebp\n\tsub $96,%esp\n\tpush %ebx\n\tpush %esi\n\tpush %edi\n\tmov 8(%ebp),%esi\n\tmov 12(%ebp),%eax\n\tmov 0x370(%esi),%edx\n\tsub 0x36c(%esi),%edx\n\tsar $2,%edx\n\txor %ebx,%ebx\n\tmov %esi,-0x5c(%ebp)\n\tmov %eax,-0x50(%ebp)\n\tmov %edx,-0x4c(%ebp)\n\ttest %edx,%edx\n\tje 1f\n\tjmp *_original_code\n1:\n\tmov %ebx,%eax\n\tpop %edi\n\tpop %esi\n\tpop %ebx\n\tmov %ebp,%esp\n\tpop %ebp\n\tret");
}
static __attribute__((naked)) void done(void){__asm__ volatile("mov %ebx,%eax\n\tpop %edi\n\tpop %esi\n\tpop %ebx\n\tmov %ebp,%esp\n\tpop %ebp\n\tret");}
static void jump(unsigned char *p,void *fn){p[0]=0xe9;uint32_t r=(uintptr_t)fn-(uintptr_t)p-5;memcpy(p+1,&r,4);}
typedef struct {unsigned char prefix[0x30];UpgradeName name;unsigned char text[96],padding[192];} Item;
static Item objects[4096];static void *items[4096];static unsigned char owner[0x378];
static unsigned rng=42;static unsigned random32(void){rng=rng*1664525+1013904223;return rng;}
static void set_name(UpgradeName *n,unsigned char *storage,const unsigned char *s,size_t length){memset(n,0,sizeof(*n));n->length=(uint32_t)length;n->capacity=length<16?15:95;unsigned char *p=length<16?n->data.local:storage;if(length>=16)n->data.heap=storage;memcpy(p,s,length);p[length]=0;}
static void count(unsigned n){void **b=items,**e=items+n;memcpy(owner+0x36c,&b,4);memcpy(owner+0x370,&e,4);}
static unsigned char xmm_before[128] __attribute__((used)),xmm_after[128] __attribute__((used));
static uint32_t padding __attribute__((used));
static uintptr_t invoke_site __attribute__((used));
static uint32_t seen[5] __attribute__((used)),before_sp __attribute__((used)),after_sp __attribute__((used));
static __attribute__((naked)) void probe(void *a,const UpgradeName *b){
 (void)a;(void)b;
 __asm__ volatile("pushal\n\tmov 36(%esp),%ecx\n\tmov 40(%esp),%edx\n\tmov $0x12345678,%ebx\n\tmov $0x23456789,%ebp\n\tmov $0x3456789a,%esi\n\tmov $0x456789ab,%edi\n\tsub _padding,%esp\n\tmov %esp,_before_sp\n\tmovdqu _xmm_before+0,%xmm0\n\tmovdqu _xmm_before+16,%xmm1\n\tmovdqu _xmm_before+32,%xmm2\n\tmovdqu _xmm_before+48,%xmm3\n\tmovdqu _xmm_before+64,%xmm4\n\tmovdqu _xmm_before+80,%xmm5\n\tmovdqu _xmm_before+96,%xmm6\n\tmovdqu _xmm_before+112,%xmm7\n\tpush %edx\n\tpush %ecx\n\tcall *_invoke_site\n\tadd $8,%esp\n\tmovdqu %xmm0,_xmm_after+0\n\tmovdqu %xmm1,_xmm_after+16\n\tmovdqu %xmm2,_xmm_after+32\n\tmovdqu %xmm3,_xmm_after+48\n\tmovdqu %xmm4,_xmm_after+64\n\tmovdqu %xmm5,_xmm_after+80\n\tmovdqu %xmm6,_xmm_after+96\n\tmovdqu %xmm7,_xmm_after+112\n\tmov %eax,_seen\n\tmov %ebx,_seen+4\n\tmov %ebp,_seen+8\n\tmov %esi,_seen+12\n\tmov %edi,_seen+16\n\tmov %esp,_after_sp\n\tadd _padding,%esp\n\tpopal\n\tret");
}

static unsigned char *legacy_site,*patched_site;
static unsigned checks;
static uint32_t both(const UpgradeName *key){
    original_code=legacy_site;uint32_t expected=reference(owner,key);
    original_code=patched_site;CHECK(reference(owner,key)==expected);checks++;return expected;
}
int main(void){
    DWORD old;
    legacy_site=VirtualAlloc(NULL,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(legacy_site);
    memcpy(legacy_site,scan_guard,sizeof(scan_guard));jump(legacy_site+0x75,done);jump(legacy_site+0xea,done);
    CHECK(VirtualProtect(legacy_site,4096,PAGE_EXECUTE_READ,&old));
    unsigned char *image=VirtualAlloc(NULL,0x556000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(image);
    patched_site=image+0x55592e;memcpy(patched_site,scan_guard,sizeof(scan_guard));
    jump(patched_site+0x75,done);jump(patched_site+0xea,done);
    for(unsigned i=0;i<sizeof(scan_guard);i++){patched_site[i]^=1;CHECK(!av_upgrade_lookup_install((uintptr_t)image));patched_site[i]^=1;}
    CHECK(VirtualProtect(image,0x556000,PAGE_EXECUTE_READ,&old));
    CHECK(av_upgrade_lookup_install((uintptr_t)image));CHECK(!av_upgrade_lookup_install((uintptr_t)image));
    CHECK(av_upgrade_lookup_status[1]==1);CHECK(!memcmp(patched_site+6,scan_guard+6,sizeof(scan_guard)-6));
    MEMORY_BASIC_INFORMATION info;CHECK(VirtualQuery(patched_site,&info,sizeof(info)));CHECK(info.Protect==PAGE_EXECUTE_READ);
    for(unsigned i=0;i<512;i++){
        items[i]=objects+i;unsigned char name[96];unsigned n=3+random32()%60;
        for(unsigned j=0;j<n;j++)name[j]=(unsigned char)(1+random32()%255);
        if(i%5==0)snprintf((char*)name,n+1,"CHARACTER%u_UPGRADE%u",i%30,i);
        set_name(&objects[i].name,objects[i].text,name,n);
    }
    UpgradeName key;unsigned char storage[96];
    for(unsigned n=0;n<=512;n++){
        count(n);for(unsigned j=0;j<40;j++){unsigned i=random32()%512;key=objects[i].name;if(j%3==0)key.length++;both(&key);}
    }
    count(512);
    for(unsigned i=0;i<512;i++){
        unsigned char s[96];unsigned n=objects[i].name.length;
        const unsigned char *t=objects[i].name.capacity<16?objects[i].name.data.local:objects[i].name.data.heap;
        for(unsigned j=0;j<n;j++)s[j]=t[j]>='a'&&t[j]<='z'?t[j]-32:t[j];
        set_name(&key,storage,s,n);both(&key);
    }
    items[400]=items[20];key=objects[20].name;CHECK(both(&key)==20);items[400]=objects+400;
    /* No cached result survives a live name edit, reorder or vector replacement. */
    count(8);set_name(&objects[3].name,objects[3].text,(const unsigned char *)"unique",6);key=objects[3].name;CHECK(both(&key)==3);
    set_name(&objects[3].name,objects[3].text,(const unsigned char *)"changed",7);CHECK(both(&key)==8);
    key=objects[3].name;void *tmp=items[3];items[3]=items[7];items[7]=tmp;CHECK(both(&key)==7);
    items[0]=items[7];items[1]=NULL;CHECK(both(&key)==0);items[1]=objects+1;
    /* Every XMM register may be live in specialized native callers. */
    for(unsigned i=0;i<128;i++)xmm_before[i]=(unsigned char)(17+i*29);
    invoke_site=(uintptr_t)reference;
    for(unsigned variant=0;variant<3;variant++){
        count(variant==0?0:8);key=objects[3].name;if(variant==2)key.length++;
        uint32_t expected=both(&key);
        for(padding=0;padding<16;padding+=4){
            original_code=legacy_site;probe(owner,&key);CHECK(!memcmp(xmm_before,xmm_after,128));
            original_code=patched_site;probe(owner,&key);CHECK(!memcmp(xmm_before,xmm_after,128));
            CHECK(seen[0]==expected&&seen[1]==0x12345678&&seen[2]==0x23456789&&seen[3]==0x3456789a&&seen[4]==0x456789ab&&before_sp==after_sp);
        }
    }
    /* Both the pointer vector and compared strings end at inaccessible pages. */
    unsigned char *guard=VirtualAlloc(NULL,24576,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);CHECK(guard);
    for(unsigned page=1;page<6;page+=2)CHECK(VirtualProtect(guard+4096*page,4096,PAGE_NOACCESS,&old));
    for(unsigned n=1;n<17;n++){
        void **b=(void **)(guard+4096-n*4),**e=b+n;
        for(unsigned i=0;i<n;i++)b[i]=objects+i;
        memcpy(owner+0x36c,&b,4);memcpy(owner+0x370,&e,4);
        for(unsigned len=16;len<64;len++){
            unsigned char *a=guard+12288-len-1,*z=guard+20480-len-1;
            memset(a,'a',len);a[len]=0;memset(z,'A',len);z[len]=0;
            UpgradeName saved=objects[n-1].name;objects[n-1].name.length=len;objects[n-1].name.capacity=len;objects[n-1].name.data.heap=a;
            key=objects[n-1].name;key.data.heap=z;both(&key);z[len-1]='B';both(&key);objects[n-1].name=saved;
        }
    }
    CHECK(VirtualFree(guard,0,MEM_RELEASE));CHECK(VirtualFree(image,0,MEM_RELEASE));CHECK(VirtualFree(legacy_site,0,MEM_RELEASE));
    printf("PASS %u original/patched scan comparisons, live changes, first duplicate, null later slot, bounds, 117 guards, RX restoration, GPR/XMM and four stack alignments.\n",checks);return 0;
}
