/* callchain: a multiply-rotate hash over mem built from nested bpf-to-bpf
 * calls: entry -> round5 -> mix -> rotl, plus load8 and avail. Not recursive.
 * Five-argument calls exercise r1-r5, and the loop state in entry has to
 * survive the calls in callee-saved registers. */
#include "common.h"

ENTRY;
FN uint64_t rotl(uint64_t x, unsigned r);
FN uint64_t mix(uint64_t h, uint64_t v, uint64_t k);
FN uint64_t round5(uint64_t h, uint64_t a, uint64_t b, uint64_t c, uint64_t d);
FN unsigned long avail(unsigned long len, unsigned long off);
FN uint64_t load8(unsigned char *mem, unsigned long len, unsigned long off);

ENTRY {
    uint64_t h = 0x243f6a8885a308d3ull ^ len;
    for (unsigned long off = 0; off < len; off += 32) {
        uint64_t a = load8(mem, len, off);
        uint64_t b = load8(mem, len, off + 8);
        uint64_t c = load8(mem, len, off + 16);
        uint64_t d = load8(mem, len, off + 24);
        h = round5(h, a, b, c, d);
    }
    return mix(h, len, 0xff51afd7ed558ccdull);
}

FN uint64_t rotl(uint64_t x, unsigned r) {
    r &= 63;
    return r ? (x << r) | (x >> (64 - r)) : x;
}

FN uint64_t mix(uint64_t h, uint64_t v, uint64_t k) {
    h ^= v;
    h *= k;
    return rotl(h, 31) ^ (h >> 29);
}

FN uint64_t round5(uint64_t h, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    h = mix(h, a, 0x9e3779b97f4a7c15ull);
    h = mix(h, b, 0xc2b2ae3d27d4eb4full);
    h = mix(h, c, 0x165667b19e3779f9ull);
    h = mix(h, d, 0x27d4eb2f165667c5ull);
    return h;
}

FN unsigned long avail(unsigned long len, unsigned long off) { return off < len ? len - off : 0; }

FN uint64_t load8(unsigned char *mem, unsigned long len, unsigned long off) {
    unsigned long n = avail(len, off);
    uint64_t v = 0;
    for (unsigned long i = 0; i < 8 && i < n; i++) v |= (uint64_t)mem[off + i] << (8 * i);
    return v;
}
