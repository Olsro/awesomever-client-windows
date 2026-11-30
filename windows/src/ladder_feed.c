/* AwesomEver module: decodes the ranking pages the server sends, checking the size of every field before reading it.
 */
#include "ladder_feed.h"
#include <limits.h>
#include <string.h>

typedef struct { const uint8_t *data; size_t size, position; int valid; } Reader;
static uint64_t read_le(Reader *r, unsigned width) {
    uint64_t value = 0; unsigned i;
    if (!r->valid || width > r->size-r->position) { r->valid = 0; return 0; }
    for (i=0; i<width; i++) value |= (uint64_t)r->data[r->position++] << (8*i);
    return value;
}
static int platform_id(uint64_t id) { return id >= UINT64_C(10000000000000000) && id < UINT64_C(100000000000000000); }
static int native_int(uint32_t value) { return value <= INT32_MAX; }
static int name_valid(const uint8_t *p, size_t size) {
    size_t i=0; unsigned units=0;
    if (!size || size>320) return 0;
    while (i<size) {
        uint32_t cp, minimum; unsigned continuation, j; uint8_t first=p[i++];
        if (first<0x80) { cp=first; minimum=0; continuation=0; }
        else if (first>=0xc2 && first<=0xdf) { cp=first&31; minimum=0x80; continuation=1; }
        else if (first>=0xe0 && first<=0xef) { cp=first&15; minimum=0x800; continuation=2; }
        else if (first>=0xf0 && first<=0xf4) { cp=first&7; minimum=0x10000; continuation=3; }
        else return 0;
        if (continuation>size-i) return 0;
        for (j=0; j<continuation; j++) { uint8_t b=p[i++]; if ((b&0xc0)!=0x80) return 0; cp=(cp<<6)|(b&63); }
        if (cp<minimum || cp>0x10ffff || (cp>=0xd800 && cp<=0xdfff) || cp<32 || (cp>=127 && cp<=159)) return 0;
        units += cp>0xffff ? 2 : 1;
        if (units>80) return 0;
    }
    return 1;
}
int av_ladder_decode(const uint8_t *packet, size_t length, AvLadderSnapshot *output) {
    Reader r; AvLadderSnapshot decoded; unsigned i,j;
    if (!output) return 0;
    memset(output,0,sizeof(*output));
    if (!packet || length<56 || length>AV_LADDER_MAX_PACKET ||
        (memcmp(packet,"AVLDR001",8) && memcmp(packet,"AVLDR002",8))) return 0;
    memset(&decoded,0,sizeof(decoded)); r.data=packet; r.size=length; r.position=8; r.valid=1;
    decoded.version=packet[7]=='2'?2u:1u;
    decoded.season=(uint32_t)read_le(&r,4); decoded.population=(uint32_t)read_le(&r,4);
    decoded.count=(uint32_t)read_le(&r,4); decoded.from=(uint32_t)read_le(&r,4);
    decoded.own_platform_id=read_le(&r,8); decoded.own_rank=(uint32_t)read_le(&r,4);
    decoded.own_points=(uint32_t)read_le(&r,4); decoded.own_league=(uint32_t)read_le(&r,4);
    decoded.flags=(uint32_t)read_le(&r,4); decoded.as_of=read_le(&r,8);
    if (!decoded.season || !native_int(decoded.season) || !native_int(decoded.population) || decoded.count>100 ||
        decoded.count>decoded.population || !native_int(decoded.from) || !platform_id(decoded.own_platform_id) ||
        decoded.own_rank>decoded.population || decoded.own_points>1000000000 || decoded.own_league<1 || decoded.own_league>9 ||
        (!decoded.own_rank && (decoded.own_points || decoded.own_league!=9)) || decoded.flags>15 ||
        (decoded.flags&3)==3 || (decoded.flags&12)==12 || !decoded.as_of || decoded.as_of>INT64_MAX ||
        ((decoded.flags&4) ? decoded.from!=0 : decoded.from==0)) return 0;
    for (i=0; i<decoded.count; i++) {
        AvLadderRow *row=&decoded.rows[i];
        row->platform_id=read_le(&r,8); row->rank=(uint32_t)read_le(&r,4); row->points=(uint32_t)read_le(&r,4);
        row->league=(uint32_t)read_le(&r,4); row->games=(uint32_t)read_le(&r,4);
        row->wins=(uint32_t)read_le(&r,4); row->abandons=(uint32_t)read_le(&r,4);
        row->favourite_type=UINT32_MAX;
        if(decoded.version==2) {
            row->career_games=(uint32_t)read_le(&r,4);row->career_wins=(uint32_t)read_le(&r,4);
            row->favourite_type=(uint32_t)read_le(&r,4);
            if(!native_int(row->career_games)||row->career_games<row->games||row->career_wins<row->wins||
               row->career_wins>row->career_games||row->wins>row->games||
               row->career_games-row->career_wins<row->games-row->wins||
               (row->favourite_type!=UINT32_MAX && (row->favourite_type>=34 || !row->career_games))) return 0;
        }
        row->name_bytes=(uint16_t)read_le(&r,2);
        if (!r.valid || !platform_id(row->platform_id) || !row->rank || row->rank>decoded.population ||
            row->points>1000000000 || row->league<1 || row->league>9 || !native_int(row->games) ||
            (uint64_t)row->wins+row->abandons>row->games || (i && row->rank<=decoded.rows[i-1].rank) ||
            (!(decoded.flags&4) && (uint64_t)row->rank!=(uint64_t)decoded.from+i) ||
            row->name_bytes>r.size-r.position) return 0;
        for (j=0; j<i; j++) if (row->platform_id==decoded.rows[j].platform_id) return 0;
        if (row->platform_id==decoded.own_platform_id && (row->rank!=decoded.own_rank ||
            row->points!=decoded.own_points || row->league!=decoded.own_league)) return 0;
        row->name=r.data+r.position;
        if (!name_valid(row->name,row->name_bytes)) return 0;
        r.position+=row->name_bytes;
    }
    if (!r.valid || r.position!=r.size) return 0;
    *output=decoded; return 1;
}
