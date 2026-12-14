/* popcnt: total number of set bits in mem. Whole little-endian u64 words use
 * a SWAR popcount; the tail is counted byte by byte. */
#include "common.h"

static uint64_t pc64(uint64_t x) {
    x = x - ((x >> 1) & 0x5555555555555555ull);
    x = (x & 0x3333333333333333ull) + ((x >> 2) & 0x3333333333333333ull);
    x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0full;
    return (x * 0x0101010101010101ull) >> 56;
}

ENTRY {
    uint64_t total = 0;
    unsigned long i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w = 0;
        for (int k = 7; k >= 0; k--) w = w << 8 | mem[i + k];
        total += pc64(w);
    }
    for (; i < len; i++) total += pc64(mem[i]);
    return total;
}
