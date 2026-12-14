/* fib: the n-th Fibonacci number modulo 2^64 for n = mem[0] (0 if mem is
 * empty), plus len. A plain counted loop. */
#include "common.h"

ENTRY {
    uint64_t n = len >= 1 ? mem[0] : 0;
    uint64_t a = 0, b = 1;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t t = a + b;
        a = b;
        b = t;
    }
    return a + len;
}
