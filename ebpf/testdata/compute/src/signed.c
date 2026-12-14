/* signed: a mix of signed and unsigned 64- and 32-bit arithmetic over four
 * little-endian i64 values a, b, c, d read from mem (missing bytes read as
 * zero): division and modulo with explicit divide-by-zero and -1 handling,
 * arithmetic and logical shifts with masked counts, sign-extending casts and
 * comparisons. Division semantics are pinned in C (x / 0 == 0, x % 0 == x,
 * INT_MIN / -1 wraps, INT_MIN % -1 == 0) so that native and BPF agree.
 *
 * BPF before cpu v4 has no signed division, so there it is built from
 * unsigned operations; v4 (-DBPF_SDIV) and the native oracle use the real
 * operators. */
#include "common.h"

#if defined(NATIVE) || defined(BPF_SDIV)
#define PLAIN_SDIV 1
#endif

ENTRY;
FN uint64_t rd64(unsigned char *mem, unsigned long len, unsigned long idx);
FN int64_t sdiv64(int64_t a, int64_t b);
FN int64_t smod64(int64_t a, int64_t b);
FN int32_t sdiv32(int32_t a, int32_t b);
FN int32_t smod32(int32_t a, int32_t b);

ENTRY {
    int64_t a = (int64_t)rd64(mem, len, 0);
    int64_t b = (int64_t)rd64(mem, len, 1);
    int64_t c = (int64_t)rd64(mem, len, 2);
    int64_t d = (int64_t)rd64(mem, len, 3);
    uint64_t ua = (uint64_t)a, ub = (uint64_t)b, uc = (uint64_t)c, ud = (uint64_t)d;
    uint64_t r = 0;

    r += (uint64_t)sdiv64(a, b);
    r ^= (uint64_t)smod64(a, b) * 3u;
    r += (uint64_t)(a >> (uc & 63));       /* arithmetic shift right */
    r ^= ua << (uc & 63);                  /* shift left */
    r += ua >> (ud & 63);                  /* logical shift right */
    r ^= ub ? ua / ub : 0;                 /* unsigned division */
    r += ub ? ua % ub : ua;                /* unsigned modulo */

    int32_t x = (int32_t)ua, y = (int32_t)ub;
    r ^= (uint64_t)(int64_t)sdiv32(x, y);
    r += (uint64_t)(int64_t)smod32(x, y);
    r ^= (uint64_t)(int64_t)(x >> (uc & 31)) << 1;
    r += (uint32_t)x >> (ud & 31);
    r ^= (uint32_t)y ? (uint32_t)x / (uint32_t)y : 0u;
    r += (uint32_t)y ? (uint32_t)x % (uint32_t)y : (uint32_t)x;

    r ^= (uint64_t)(int64_t)(int8_t)ud << 7;       /* sign-extending casts */
    r += (uint64_t)(int64_t)(int16_t)uc << 3;
    r ^= (uint64_t)(int64_t)(int32_t)ud;
    r += (uint64_t)(uint8_t)ua * 257u + (uint16_t)ub;
    r ^= (uint64_t)(a < b) | (uint64_t)(ua < ub) << 1 | (uint64_t)(c <= d) << 2 | (uint64_t)(uc >= ud) << 3;
    r += (uint64_t)(a < 0 ? -ua : ua);      /* absolute value, wraps for INT64_MIN */
    r += ua * ub - uc * ud;
    return r;
}

FN uint64_t rd64(unsigned char *mem, unsigned long len, unsigned long idx) {
    uint64_t v = 0;
    for (unsigned long i = 0; i < 8; i++) {
        unsigned long p = idx * 8 + i;
        if (p < len) v |= (uint64_t)mem[p] << (8 * i);
    }
    return v;
}

#ifdef PLAIN_SDIV
FN int64_t sdiv64(int64_t a, int64_t b) {
    if (b == 0) return 0;
    if (b == -1) return (int64_t)(0 - (uint64_t)a);
    return a / b;
}
FN int64_t smod64(int64_t a, int64_t b) {
    if (b == 0) return a;
    if (b == -1) return 0;
    return a % b;
}
FN int32_t sdiv32(int32_t a, int32_t b) {
    if (b == 0) return 0;
    if (b == -1) return (int32_t)(0u - (uint32_t)a);
    return a / b;
}
FN int32_t smod32(int32_t a, int32_t b) {
    if (b == 0) return a;
    if (b == -1) return 0;
    return a % b;
}
#else
FN int64_t sdiv64(int64_t a, int64_t b) {
    if (b == 0) return 0;
    uint64_t ua = a < 0 ? 0 - (uint64_t)a : (uint64_t)a;
    uint64_t ub = b < 0 ? 0 - (uint64_t)b : (uint64_t)b;
    uint64_t q = ua / ub;
    return (int64_t)((a < 0) != (b < 0) ? 0 - q : q);
}
FN int64_t smod64(int64_t a, int64_t b) {
    if (b == 0) return a;
    uint64_t ua = a < 0 ? 0 - (uint64_t)a : (uint64_t)a;
    uint64_t ub = b < 0 ? 0 - (uint64_t)b : (uint64_t)b;
    uint64_t m = ua % ub;
    return (int64_t)(a < 0 ? 0 - m : m);
}
FN int32_t sdiv32(int32_t a, int32_t b) { return (int32_t)sdiv64(a, b); }
FN int32_t smod32(int32_t a, int32_t b) { return (int32_t)smod64(a, b); }
#endif
