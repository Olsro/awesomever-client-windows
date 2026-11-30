/* AwesomEver module: reads the small footer the build step appends to the game file, to locate the patch's own code and data inside it; it checks sizes and never trusts the file shape.
 */
#include "embedded_image.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define LIMIT (64u*1024u*1024u)
#define FOOTER 80u
static uint32_t d32(const unsigned char *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static unsigned d16(const unsigned char *p){return p[0]|(unsigned)p[1]<<8;}
static void p32(unsigned char *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(v>>(8*i));}
static uint32_t maximum(uint32_t a,uint32_t b){return a>b?a:b;}
static uint32_t aligned(uint32_t n,uint32_t a){return (n+a-1)&~(a-1);}
static int zero(const unsigned char *p,size_t n){while(n--)if(*p++)return 0;return 1;}
typedef struct {const unsigned char *b;size_t length;uint32_t nt,opt,table,count,headers,image,base;} Pe;
static int pe(Pe *p,const unsigned char *b,size_t length){
    if(!b||length<512||length>LIMIT||b[0]!='M'||b[1]!='Z')return 0;
    uint32_t nt=d32(b+60);if(nt>length-248||memcmp(b+nt,"PE\0\0",4)||d16(b+nt+4)!=0x14c||d16(b+nt+20)!=224)return 0;
    uint32_t opt=nt+24,count=d16(b+nt+6),headers=d32(b+opt+60),table=opt+224;
    if(d16(b+opt)!=0x10b||d32(b+opt+32)!=4096||d32(b+opt+36)!=512||d32(b+opt+92)!=16||
       !count||count>96||headers>4096||headers>length||headers%512||table+count*40>headers)return 0;
    uint32_t image=d32(b+opt+56);if(!image||image>LIMIT||image%4096)return 0;
    *p=(Pe){b,length,nt,opt,table,count,headers,image,d32(b+opt+28)};return 1;
}
static const unsigned char *section(const Pe *p,uint32_t i){return p->b+p->table+40*i;}
static uint32_t directory(const Pe *p,unsigned i){return d32(p->b+p->opt+96+8*i);}
static uint32_t dirsize(const Pe *p,unsigned i){return d32(p->b+p->opt+100+8*i);}
static const unsigned char *mapped(const Pe *p,uint32_t rva,uint32_t n,unsigned required,uint32_t *index){
    for(uint32_t i=0;i<p->count;i++){
        const unsigned char *s=section(p,i);uint32_t va=d32(s+12),raw=d32(s+20),size=d32(s+16);
        if(rva>=va&&rva-va<=size&&n<=size-(rva-va)&&raw<=p->length&&size<=p->length-raw&&
           (d32(s+36)&required)==required){if(index)*index=i;return p->b+raw+(rva-va);}
    }return NULL;
}
static int text(const Pe *p,uint32_t rva,uint32_t minimum_rva,unsigned skip,char *out,size_t capacity){
    if(rva<minimum_rva||rva>LIMIT-skip)return 0;
    rva+=skip;
    for(size_t n=0;n<capacity;n++){
        const unsigned char *c=mapped(p,rva+(uint32_t)n,1,0,NULL);if(!c)return 0;
        out[n]=(char)*c;if(!*c)return n!=0;
        if(*c<33||*c>126)return 0;
    }return 0;
}
static int same_ascii(const char *a,const char *b){
    while(*a&&*b){unsigned x=(unsigned char)*a++,y=(unsigned char)*b++;if(x>='A'&&x<='Z')x+=32;if(x!=y)return 0;}return !*a&&!*b;
}
static int allowed_dll(const char *name){
    static const char *names[]={"advapi32.dll","bcrypt.dll","crypt32.dll","iphlpapi.dll","kernel32.dll","msvcrt.dll","user32.dll","ws2_32.dll"};
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);i++)if(same_ascii(name,names[i]))return 1;
    return 0;
}
static int imports(const Pe *old,const Pe *now,uint32_t *exit_iat){
    uint32_t a=directory(old,1),as=dirsize(old,1),b=directory(now,1),bs=dirsize(now,1),count=0;
    const unsigned char *src=mapped(old,a,as,0,NULL),*dst=mapped(now,b,bs,0,NULL);
    if(!src||!dst||as<20||bs<20||bs%20||bs>64*20)return 0;
    while(count+20<=as&&count<64*20&&!zero(src+count,20))count+=20;
    if(count+20>as||count+20>bs||!zero(src+count,20)||memcmp(src,dst,count)||!zero(dst+bs-20,20))return 0;
    *exit_iat=0;
    for(uint32_t off=0;off<count;off+=20){
        char dll[64],name[256];const unsigned char *d=src+off;
        if(!text(old,d32(d+12),0,0,dll,sizeof(dll)))return 0;
        if(!same_ascii(dll,"kernel32.dll"))continue;
        for(unsigned i=0;i<4096;i++){
            const unsigned char *t=mapped(old,d32(d)+4*i,4,0,NULL);if(!t)return 0;
            uint32_t value=d32(t);if(!value)break;if(value&0x80000000u)continue;
            if(!text(old,value,0,2,name,sizeof(name)))return 0;
            if(!strcmp(name,"ExitProcess"))*exit_iat=d32(d+16)+4*i;
        }
    }
    for(uint32_t off=count;off+20<bs;off+=20){
        const unsigned char *d=dst+off;char dll[64],name[512];
        uint32_t lookup=d32(d),iat=d32(d+16);
        if(d32(d+4)||d32(d+8)||lookup<old->image||iat<old->image||
           !text(now,d32(d+12),old->image,0,dll,sizeof(dll))||!allowed_dll(dll))return 0;
        unsigned i;
        for(i=0;i<4096;i++){
            const unsigned char *l=mapped(now,lookup+4*i,4,0,NULL),*t=mapped(now,iat+4*i,4,0x80000000u,NULL);
            if(!l||!t||d32(l)!=d32(t))return 0;
            uint32_t value=d32(l);if(!value)break;
            if(value&0x80000000u){if(value&0x7fff0000u)return 0;}
            else if(!text(now,value,old->image,2,name,sizeof(name)))return 0;
        }if(i==4096)return 0;
    }return *exit_iat!=0;
}
static int compare_u32(const void *a,const void *b){uint32_t x=*(const uint32_t *)a,y=*(const uint32_t *)b;return x<y?-1:x>y;}
static int read_relocs(const Pe *p,uint32_t **values,size_t *count){
    uint32_t size=dirsize(p,5);const unsigned char *b=mapped(p,directory(p,5),size,0,NULL);
    if(!b||size<8||size>4*1024*1024)return 0;
    uint32_t *out=malloc((size/2)*sizeof(*out));if(!out)return 0;size_t n=0;
    for(uint32_t pos=0;pos<size;){
        if(size-pos<8)goto bad;
        uint32_t page=d32(b+pos),block=d32(b+pos+4);
        if(page%4096||page>=p->image||block<8||block%4||block>size-pos)goto bad;
        for(uint32_t j=8;j<block;j+=2){unsigned item=d16(b+pos+j);if(!(item>>12))continue;
            if(item>>12!=3)goto bad;
            uint32_t rva=page+(item&4095);if(!mapped(p,rva,4,0,NULL))goto bad;out[n++]=rva;
        }pos+=block;
    }
    qsort(out,n,sizeof(*out),compare_u32);for(size_t i=1;i<n;i++)if(out[i]==out[i-1])goto bad;
    *values=out;*count=n;return 1;
bad:free(out);return 0;
}
static int relocs(const Pe *old,const Pe *now,uint32_t entry){
    uint32_t *a=NULL,*b=NULL;size_t an=0,bn=0,at=0;int ok=0,shim=0;
    if(!read_relocs(old,&a,&an)||!read_relocs(now,&b,&bn))goto done;
    for(size_t i=0;i<bn;i++){
        if(b[i]<old->image){if(at>=an||a[at++]!=b[i])goto done;}
        else if(b[i]>=entry){if(b[i]!=entry+23)goto done;shim++;}
    }ok=at==an&&shim==1;
done:free(a);free(b);return ok;
}
int av_embedded_recover(const unsigned char *bytes,size_t size,unsigned char **original,size_t *original_size){
    unsigned char *copy=NULL;unsigned char expected[4096];Pe old,now;int ok=0;
    if(!original||!original_size)return 0;
    *original=NULL;*original_size=0;
    if(!bytes||size<FOOTER+512||size>LIMIT)return 0;
    const unsigned char *f=bytes+size-FOOTER;
    if(memcmp(f,"AVEXE-GRAFT-V2\0\0",16)||d32(f+16)!=2||d32(f+44))return 0;
    uint32_t length=d32(f+20),oh=d32(f+24),nh=d32(f+28),saved=d32(f+32);
    if(oh<512||oh>nh||nh>4096||oh%512||nh%512||length<oh||length>LIMIT||
       length+nh-oh>saved||saved>size-FOOTER||d32(f+36)!=oh||d32(f+40)!=saved||saved+oh!=size-FOOTER)return 0;
    if(!pe(&now,bytes,saved)||now.headers!=nh)return 0;
    copy=malloc(length);if(!copy)return 0;
    memcpy(copy,bytes+saved,oh);memcpy(copy+oh,bytes+nh,length-oh);
    if(!pe(&old,copy,length)||old.headers!=oh||old.table!=now.table||old.count+3>now.count||old.image>=now.image)goto done;
    uint32_t shift=nh-oh;
    /* Reconstruct debug file pointers. All original data will then remain
     * subject to the caller's pinned original SHA-256, not this footer. */
    uint32_t ds=dirsize(&old,6),dr=directory(&old,6);
    if(ds){const unsigned char *debug=mapped(&old,dr,ds,0,NULL);if(!debug||ds%28)goto done;
        for(uint32_t i=0;i<ds;i+=28){size_t off=(size_t)(debug-copy)+i+24;uint32_t v=d32(copy+off);
            if(v){if(v<nh||v>=length+shift)goto done;p32(copy+off,v-shift);}}
    }
    memcpy(expected,copy,oh);
    expected[old.nt+6]=(unsigned char)now.count;expected[old.nt+7]=0;
    for(unsigned i=0;i<3;i++){unsigned off=(unsigned[]){16,56,60}[i];p32(expected+old.opt+off,d32(bytes+now.opt+off));}
    if(d32(bytes+now.opt+64))goto done;
    p32(expected+old.opt+64,0);
    for(unsigned i=0;i<2;i++){unsigned index=(unsigned[]){1,5}[i];memcpy(expected+old.opt+96+8*index,bytes+now.opt+96+8*index,8);}
    for(uint32_t i=0;i<old.count;i++){const unsigned char *s=section(&old,i);uint32_t raw=d32(s+20),n=d32(s+16);
        if(raw>length||n>length-raw)goto done;
        if(n)p32(expected+old.table+40*i+20,raw+shift);
    }
    if(memcmp(expected,bytes,old.table+40*old.count)||!zero(copy+old.table+40*old.count,oh-old.table-40*old.count)||
       !zero(bytes+now.table+40*now.count,nh-now.table-40*now.count))goto done;
    uint32_t raw_end=length+shift,va_end=old.image;
    for(uint32_t i=old.count;i<now.count;i++){
        const unsigned char *s=section(&now,i);uint32_t virtual_size=d32(s+8),va=d32(s+12),n=d32(s+16),raw=d32(s+20),flags=d32(s+36);
        if(!virtual_size||virtual_size>LIMIT||va<va_end||va%4096||va>now.image||maximum(n,virtual_size)>now.image-va||
           flags&0x02000000u||(flags&0xa0000000u)==0xa0000000u||!zero(s+24,12))goto done;
        if(i+2<now.count){unsigned ordinal=i-old.count;char name[8]={'.','a','v',(char)('0'+ordinal/10),(char)('0'+ordinal%10),0,0,0};
            if(memcmp(s,name,8)||(flags!=0x60000060u&&flags!=0xc0000040u&&flags!=0x40000040u&&flags!=0xc0000080u))goto done;
        }else if(i+2==now.count){if(memcmp(s,".aventry",8)||flags!=0x60000020u||virtual_size!=28)goto done;}
        else if(memcmp(s,".avmeta\0",8)||flags!=0x40000040u)goto done;
        uint32_t next=aligned(raw_end,512);
        if(next>saved||!zero(bytes+raw_end,next-raw_end))goto done;
        if(n){if(n%512||raw!=next||raw>saved||n>saved-raw)goto done;raw_end=raw+n;}
        else{if(raw||flags!=0xc0000080u)goto done;raw_end=next;}
        va_end=aligned(va+maximum(n,virtual_size),4096);
    }
    if(raw_end!=saved||va_end!=now.image)goto done;
    const unsigned char *entry_section=section(&now,now.count-2),*meta=section(&now,now.count-1);
    uint32_t entry=d32(entry_section+12),meta_rva=d32(meta+12),is=dirsize(&now,1),rs=dirsize(&now,5),exit_iat;
    if(d32(bytes+now.opt+16)!=entry||directory(&now,1)!=meta_rva||directory(&now,5)!=meta_rva+is||
       is>d32(meta+8)||rs!=d32(meta+8)-is||!imports(&old,&now,&exit_iat)||!relocs(&old,&now,entry))goto done;
    const unsigned char *code=mapped(&now,entry,28,0x20000000u,NULL);
    static const unsigned char prefix[5]={0x9c,0x60,0x6a,0,0xe8},middle[7]={0x85,0xc0,0x75,7,0x61,0x9d,0xe9},end[3]={0x50,0xff,0x15};
    if(!code||memcmp(code,prefix,5)||memcmp(code+9,middle,7)||memcmp(code+20,end,3)||code[27]!=0xcc||
       entry+20+d32(code+16)!=d32(copy+old.opt+16)||d32(code+23)!=old.base+exit_iat)goto done;
    uint32_t target=entry+9+d32(code+5),index;
    if(target<old.image||!mapped(&now,target,1,0x20000000u,&index)||index>=now.count-2)goto done;
    *original=copy;*original_size=length;copy=NULL;ok=1;
done:free(copy);return ok;
}
