//go:build linux && amd64

#include "textflag.h"

// func int80(nr, a1, a2, a3 uintptr) uintptr
//
// The system call of the 32-bit ABI: the number in AX and the arguments in BX,
// CX and DX, as a 32-bit program makes it. The result is the 32-bit AX.
TEXT ·int80(SB), NOSPLIT, $0-40
	MOVQ nr+0(FP), AX
	MOVQ a1+8(FP), BX
	MOVQ a2+16(FP), CX
	MOVQ a3+24(FP), DX
	INT  $0x80
	MOVL AX, AX
	MOVQ AX, ret+32(FP)
	RET
