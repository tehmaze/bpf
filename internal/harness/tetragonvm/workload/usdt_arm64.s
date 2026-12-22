//go:build linux && arm64

#include "textflag.h"

// SITE is a function with one USDT probe site: the last NOP before its RET.
// Each argument of the probe is in the register that usdtArgs names for it.
#define SITE(name) \
TEXT name(SB), NOSPLIT, $0-32; \
	MOVD out+0(FP), R0; \
	MOVW n+8(FP), R1; \
	MOVD m+16(FP), R2; \
	MOVD s+24(FP), R3; \
	WORD $0xd503201f; \
	RET

SITE(·usdtMain)
SITE(·usdtOther)
SITE(·usdtTwice1)
SITE(·usdtTwice2)
