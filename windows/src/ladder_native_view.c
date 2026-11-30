/* AwesomEver module: converts a decoded ranking page into the exact records the game's ranking UI reads.
 */
#include "ladder_native_view.h"
#include <string.h>

typedef char av_native_string_size[(sizeof(AvNativeString32)==24)?1:-1];
typedef char av_native_entry_size[(sizeof(AvNativeEntry32)==80)?1:-1];
typedef char av_native_entry_identity[(offsetof(AvNativeEntry32,platform_low)==0x38)?1:-1];
typedef char av_native_entry_details[(offsetof(AvNativeEntry32,details_begin)==0x40)?1:-1];
/* Inverse of owned 00a37fe0; these are character identity keys, neither wire
 * class IDs nor unlock IDs. Unknown maps to 0, which the original returns -1. */
static const uint32_t favourite_keys[34]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,
    16,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36};

/* Only called with names accepted by av_ladder_decode: canonical UTF-8,
 * no controls/surrogates and at most 80 UTF-16 code units. */
static uint32_t utf16(const AvLadderRow *row, uint16_t out[81]) {
    size_t position=0; uint32_t units=0;
    while(position<row->name_bytes) {
        uint32_t cp; unsigned remaining; uint8_t first=row->name[position++];
        if(first<0x80) { cp=first; remaining=0; }
        else if(first<0xe0) { cp=first&31; remaining=1; }
        else if(first<0xf0) { cp=first&15; remaining=2; }
        else { cp=first&7; remaining=3; }
        while(remaining--) cp=(cp<<6)|(row->name[position++]&63);
        if(cp>0xffff) {
            cp-=0x10000; out[units++]=(uint16_t)(0xd800+(cp>>10));
            out[units++]=(uint16_t)(0xdc00+(cp&1023));
        } else out[units++]=(uint16_t)cp;
    }
    out[units]=0; return units;
}
int av_ladder_native_view(const uint8_t *packet,size_t length,
    uint32_t base_address,AvNativeLadderView *output) {
    AvLadderSnapshot snapshot; uint32_t i, pointers;
    if(!output) return 0;
    memset(output,0,sizeof(*output));
    if(base_address<0x10000 || base_address%4 ||
       (uint64_t)base_address+sizeof(*output)>UINT32_MAX ||
       !av_ladder_decode(packet,length,&snapshot)) return 0;
    output->count=snapshot.count;
    pointers=base_address+(uint32_t)offsetof(AvNativeLadderView,entry_pointers);
    output->vector.begin=pointers;
    output->vector.end=pointers+snapshot.count*4;
    output->vector.capacity=output->vector.end;
    for(i=0;i<snapshot.count;i++) {
        AvNativeEntry32 *entry=&output->entries[i];
        const AvLadderRow *row=&snapshot.rows[i];
        uint32_t units=utf16(row,output->names[i]),points=row->points;
        unsigned digits=0,j; char reversed[10];
        output->entry_pointers[i]=base_address+
            (uint32_t)offsetof(AvNativeLadderView,entries)+i*sizeof(*entry);
        entry->rank=row->rank;
        /* Original producer 00856420 stores GetLeaderboardEntryCount here;
         * score is formatted into the narrow string at +0x20. */
        entry->population=snapshot.population;
        entry->name.length=units;
        if(units<=7) {
            entry->name.capacity=7;
            memcpy(entry->name.storage,output->names[i],(units+1)*2);
        } else {
            uint32_t address=base_address+(uint32_t)offsetof(AvNativeLadderView,names)+
                i*sizeof(output->names[i]);
            entry->name.capacity=80;
            memcpy(entry->name.storage,&address,4);
        }
        /* Locale-independent, bounded decimal conversion for native display. */
        do {reversed[digits++]=(char)('0'+points%10);points/=10;} while(points);
        for(j=0;j<digits;j++) entry->displayed_points.storage[j]=(uint8_t)reversed[digits-1-j];
        entry->displayed_points.length=digits;
        entry->displayed_points.capacity=15;
        entry->platform_low=(uint32_t)row->platform_id;
        entry->platform_high=(uint32_t)(row->platform_id>>32);
        /* Original row renderer 008d41c0 reads season wins at key 7 and
         * season losses at key 8, adds them for "Played", and divides wins
         * by that sum for win %. Completed abandonments count as losses.
         * 008a4400 writes career wins/losses at keys 1/2, separately from
         * season counters. V2 supplies them plus a frozen favourite type. */
        output->entry_details[i][0].key=7;
        output->entry_details[i][0].value=row->wins;
        output->entry_details[i][1].key=8;
        output->entry_details[i][1].value=row->games-row->wins;
        if(snapshot.version==2) {
            output->entry_details[i][2].key=1;
            output->entry_details[i][2].value=row->career_wins;
            output->entry_details[i][3].key=2;
            output->entry_details[i][3].value=row->career_games-row->career_wins;
            output->entry_details[i][4].key=6;
            output->entry_details[i][4].value=row->favourite_type<34?favourite_keys[row->favourite_type]:0;
        }
        entry->details_begin=base_address+
            (uint32_t)offsetof(AvNativeLadderView,entry_details)+
            i*sizeof(output->entry_details[i]);
        entry->details_end=entry->details_begin+(snapshot.version==2?40:16);
        entry->details_capacity=entry->details_end;
    }
    return 1;
}
