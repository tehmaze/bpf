/* Shared definitions for the compute fixtures.
 *
 * Every program is a single freestanding translation unit that exports
 *
 *     unsigned long long entry(unsigned char *mem, unsigned long len);
 *
 * following the uBPF convention r1 = mem, r2 = len. The BPF build places all
 * functions in the "prog" ELF section (so that local calls are resolved by the
 * assembler and need no relocations), with entry first. The native build
 * (-DNATIVE) is the oracle: it adds a main() that runs entry over the hex
 * lines of an inputs file and prints "<input> <result> [<mem after>]".
 */
#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>

#ifdef NATIVE
#define SEC(name)
#else
#define SEC(name) __attribute__((section(name), used))
#endif

/* A helper function that stays a real call in the BPF build. */
#define FN SEC("prog") static __attribute__((noinline))

#define ENTRY SEC("prog") unsigned long long entry(unsigned char *mem, unsigned long len)

#ifdef NATIVE
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

unsigned long long entry(unsigned char *mem, unsigned long len);

static int hexval(int c) { return isdigit(c) ? c - '0' : tolower(c) - 'a' + 10; }

int main(int argc, char **argv) {
    char line[1 << 16];
    FILE *f;
    if (argc != 2 || !(f = fopen(argv[1], "r"))) {
        fprintf(stderr, "usage: %s inputs-file\n", argv[0]);
        return 2;
    }
    while (fgets(line, sizeof line, f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = 0;
        char *s = line;
        while (isspace((unsigned char)*s)) s++;
        char *e = s + strlen(s);
        while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
        if (!*s) continue;
        int empty = strcmp(s, "-") == 0;
        size_t n = empty ? 0 : strlen(s) / 2;
        unsigned char *mem = malloc(n ? n : 1); /* exact size: ASan catches over-reads */
        for (size_t i = 0; i < n; i++) mem[i] = (unsigned char)(hexval(s[2 * i]) * 16 + hexval(s[2 * i + 1]));
        unsigned long long r = entry(mem, n);
        printf("%s 0x%016llx", empty ? "-" : s, r);
#ifdef MODIFIES_MEM
        if (n == 0) printf(" -");
        else {
            printf(" ");
            for (size_t i = 0; i < n; i++) printf("%02x", mem[i]);
        }
#endif
        printf("\n");
        free(mem);
    }
    fclose(f);
    return 0;
}
#endif /* NATIVE */

#endif
