#ifndef AWESOMEVER_LADDER_NATIVE_VIEW_H
#define AWESOMEVER_LADDER_NATIVE_VIEW_H
#include "ladder_feed.h"

/* Borrowed, read-only source for build 3280710's synchronous 008e7de0
 * copy constructor. Never give this view to a game destructor or retain its
 * pointers in a ticket. The game must clone it, on its main thread, before the
 * view is released. Explicit uint32_t pointers keep the x86 layout testable
 * on a 64-bit build host; base_address is its actual address in the x86 game.
 */
typedef struct {
    uint8_t storage[16];
    uint32_t length, capacity;
} AvNativeString32;
typedef struct {
    uint32_t rank, population;
    AvNativeString32 name, displayed_points;
    uint32_t platform_low, platform_high;
    uint32_t details_begin, details_end, details_capacity;
    uint32_t reserved;
} AvNativeEntry32;
typedef struct {
    uint32_t begin, end, capacity;
} AvNativeVector32;
typedef struct {
    uint32_t key, value;
} AvNativeDetail32;
typedef struct {
    AvNativeVector32 vector;
    uint32_t count;
    uint32_t entry_pointers[AV_LADDER_MAX_ROWS];
    AvNativeEntry32 entries[AV_LADDER_MAX_ROWS];
    uint16_t names[AV_LADDER_MAX_ROWS][81];
    AvNativeDetail32 entry_details[AV_LADDER_MAX_ROWS][5];
} AvNativeLadderView;

/* Decodes the entire packet first. Failure clears the entire output. No game
 * function, allocator, Steam call, network request or hook is made here. */
int av_ladder_native_view(const uint8_t *packet, size_t length,
    uint32_t base_address, AvNativeLadderView *output);
#endif
