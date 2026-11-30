/* AwesomEver module: validates a ranking request before it leaves the game.
 */
#include "ladder_transport.h"
#include <limits.h>

static int identity(uint64_t n) {
    return n>=UINT64_C(10000000000000000) && n<UINT64_C(100000000000000000);
}
int av_ladder_request_valid(const AvLadderRequest *q) {
    unsigned i;
    if (!q || q->season>INT32_MAX || !q->from || q->from>INT32_MAX ||
        !q->limit || q->limit>100 || q->kind>AV_LADDER_SELECTED) return 0;
    if (q->kind!=AV_LADDER_SELECTED) return q->selected_count==0;
    if (q->selected_count>100) return 0;
    for (i=0;i<q->selected_count;i++) if (!identity(q->selected[i])) return 0;
    return 1;
}
int av_ladder_reply_matches(const uint8_t *packet,size_t length,
    uint64_t own_platform_id,const AvLadderRequest *q) {
    AvLadderSnapshot s; unsigned i,j; uint64_t first,maximum;
    if (!identity(own_platform_id) || !av_ladder_request_valid(q) ||
        !av_ladder_decode(packet,length,&s) || s.own_platform_id!=own_platform_id ||
        (q->season ? s.season!=q->season : (s.flags&1)!=0)) return 0;
    if (q->kind==AV_LADDER_SELECTED) {
        if ((s.flags&12)!=4 || s.count>q->selected_count) return 0;
        for (i=0;i<s.count;i++) {
            for (j=0;j<q->selected_count;j++) if (s.rows[i].platform_id==q->selected[j]) break;
            if (j==q->selected_count) return 0;
        }
        return 1;
    }
    if ((s.flags&12)!=(q->kind==AV_LADDER_AROUND?8u:0u) || s.count>q->limit) return 0;
    first=q->from;
    if (q->kind==AV_LADDER_AROUND) {
        maximum=s.population>=q->limit ? (uint64_t)s.population-q->limit+1 : 1;
        first=s.own_rank>q->limit/2 ? s.own_rank-q->limit/2 : 1;
        if (!s.own_rank) first=1;
        if (first>maximum) first=maximum;
    }
    return s.from==first;
}
