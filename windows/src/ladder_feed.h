#ifndef AWESOMEVER_LADDER_FEED_H
#define AWESOMEVER_LADDER_FEED_H
#include <stddef.h>
#include <stdint.h>

/* awesomever's versioned adapter transport, NOT a historical game structure.
 * The packet owns name bytes: retain it until the game-thread clone finishes.
 * Decode allocates no game objects and has no Steam/network/memory-hook calls.
 */
#define AV_LADDER_MAX_ROWS 100
#define AV_LADDER_MAX_PACKET (56 + 100 * (46 + 320))
typedef struct {
    uint64_t platform_id;
    uint32_t rank, points, league, games, wins, abandons;
    uint32_t career_games, career_wins, favourite_type;
    const uint8_t *name;
    uint16_t name_bytes;
} AvLadderRow;
typedef struct {
    uint32_t version, season, population, count, from, own_rank, own_points, own_league, flags;
    uint64_t own_platform_id, as_of;
    AvLadderRow rows[AV_LADDER_MAX_ROWS];
} AvLadderSnapshot;
/* Failure clears output: no partial packet may be delivered to a native ticket. */
int av_ladder_decode(const uint8_t *packet, size_t length, AvLadderSnapshot *output);
#endif
