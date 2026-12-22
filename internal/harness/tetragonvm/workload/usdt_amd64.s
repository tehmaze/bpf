//go:build linux && amd64

#include "textflag.h"

// SITE is a function with one USDT probe site: the last NOP before its RET.
// Each argument of the probe is in the register that usdtArgs names for it.
#define SITE(name) \
TEXT name(SB), NOSPLIT, $0-32; \
	MOVQ out+0(FP), AX; \
	MOVLQSX n+8(FP), BX; \
	MOVQ m+16(FP), CX; \
	MOVQ s+24(FP), DX; \
	BYTE $0x90; \
	RET

SITE(·usdtMain)
SITE(·usdtOther)
SITE(·usdtTwice1)
SITE(·usdtTwice2)
