/* isort: insertion sort of the little-endian u32 words in mem (len / 4 of
 * them; trailing bytes are left alone), ascending and unsigned, in place.
 * Returns n + sum((i + 1) * sorted[i]) mod 2^64. */
#include "common.h"

ENTRY {
    unsigned long n = len / 4;
    for (unsigned long i = 1; i < n; i++) {
        unsigned char *p = mem + 4 * i;
        uint32_t key = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
        unsigned long j = i;
        while (j > 0) {
            unsigned char *q = mem + 4 * (j - 1);
            uint32_t prev = (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24;
            if (prev <= key) break;
            q[4] = q[0];
            q[5] = q[1];
            q[6] = q[2];
            q[7] = q[3];
            j--;
        }
        unsigned char *d = mem + 4 * j;
        d[0] = (unsigned char)key;
        d[1] = (unsigned char)(key >> 8);
        d[2] = (unsigned char)(key >> 16);
        d[3] = (unsigned char)(key >> 24);
    }
    uint64_t sum = n;
    for (unsigned long i = 0; i < n; i++) {
        unsigned char *p = mem + 4 * i;
        uint32_t v = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
        sum += (uint64_t)(i + 1) * v;
    }
    return sum;
}
