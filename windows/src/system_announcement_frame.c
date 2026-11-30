/* AwesomEver module: reads the sender name out of a server announcement frame, purely from the message bytes.
 */
#include "system_announcement.h"
#include <string.h>
static unsigned short word(const unsigned char *p) {return (unsigned short)(p[0]|((unsigned short)p[1]<<8));}
const char *av_announcement_author(const unsigned char *f,size_t size) {
    unsigned primary,secondary,units=0;
    if(!f||size<32||f[0]!=4||f[1]!=2||f[2]!=6||f[3]!=0)return NULL;
    for(unsigned i=8;i<16;i++)if(f[i]!=(i==8?0xfe:0xff))return NULL;
    for(unsigned i=16;i<24;i++)if(f[i])return NULL;
    primary=word(f+24);secondary=word(f+26);
    if(!primary||primary>2001||secondary<2||secondary>129||size!=32+primary+secondary)return NULL;
    if(f[32+primary-1]||memchr(f+32,0,primary-1))return NULL;
    const unsigned char *author=f+32+primary;
    if(author[secondary-1]||memchr(author,0,secondary-1))return NULL;
    for(unsigned i=0;i<secondary-1;) {
        uint32_t cp=author[i++],minimum=0;unsigned more=0;
        if(cp<0x80) {}
        else if(cp>=0xc2&&cp<=0xdf){more=1;minimum=0x80;cp&=0x1f;}
        else if(cp>=0xe0&&cp<=0xef){more=2;minimum=0x800;cp&=0x0f;}
        else if(cp>=0xf0&&cp<=0xf4){more=3;minimum=0x10000;cp&=7;}
        else return NULL;
        if(i+more>secondary-1)return NULL;
        for(unsigned n=0;n<more;n++){unsigned c=author[i++];if((c&0xc0)!=0x80)return NULL;cp=(cp<<6)|(c&0x3f);}
        if(cp<minimum||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff)||cp<32||(cp>=127&&cp<=159))return NULL;
        units+=cp>0xffff?2:1;if(units>64)return NULL;
    }
    return (const char *)author;
}
