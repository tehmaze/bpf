package selftests

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// zeroCtxSize is the size of the zeroed context that a second run gets when
// the first one disagreed.
const zeroCtxSize = 512

// packet is what do_prog_test_run feeds a program: TEST_DATA_LEN zero bytes.
func packet() []byte { return make([]byte, TestDataLen) }

// faultSentinels are the errors that describe a fault of the program rather
// than a failure of the interpreter.
var faultSentinels = []error{
	bpf.ErrOutOfBounds, bpf.ErrInstructionLimit, bpf.ErrCallDepth,
	bpf.ErrUnknownHelper, bpf.ErrInvalidInstruction, bpf.ErrInvalidProgram,
}

func isFault(err error) bool {
	for _, s := range faultSentinels {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// ctxTaint returns, for each instruction, whether it dereferences memory
// through a register that holds the context pointer or a value loaded from
// the context. The analysis ignores control flow: a register counts as soon
// as anything of that kind is assigned to it anywhere in the program, and
// the registers of called functions are not distinguished. So it
// over-approximates, which is acceptable because it is only consulted when a
// run has faulted.
func ctxTaint(insns []ebpf.Instruction) (derefs []bool) {
	var tainted [11]bool
	tainted[ebpf.R1] = true
	spilled := false // a context-derived value was stored to the stack
	// Values the program spills to the stack and fills again stay
	// context-derived; the stack is treated as a single location.
	// Iterate to a fixed point: the order of assignment in the text is not
	// the order of execution.
	for changed := true; changed; {
		changed = false
		set := func(r ebpf.Register) {
			if int(r) < len(tainted) && !tainted[r] {
				tainted[r] = true
				changed = true
			}
		}
		for _, in := range insns {
			cls := in.Op & 0x07
			switch cls {
			case 0x07, 0x04: // ALU64, ALU with a register source
				if in.Op&0x08 != 0 && in.Src <= 10 && tainted[in.Src] {
					set(in.Dst)
				}
			case 0x01: // LDX
				if in.Src <= 10 && (tainted[in.Src] && in.Src != ebpf.R10 || in.Src == ebpf.R10 && spilled) {
					set(in.Dst)
				}
			case 0x03: // STX
				if in.Dst == ebpf.R10 && in.Src <= 10 && tainted[in.Src] && !spilled {
					spilled, changed = true, true
				}
			}
		}
	}
	derefs = make([]bool, len(insns))
	for i, in := range insns {
		switch in.Op & 0x07 {
		case 0x01: // LDX
			derefs[i] = in.Src <= 10 && tainted[in.Src] && in.Src != ebpf.R10
		case 0x02, 0x03: // ST, STX
			derefs[i] = in.Dst <= 10 && tainted[in.Dst] && in.Dst != ebpf.R10
		}
	}
	return derefs
}

func evalRetval(c *Case, built []maps.Map, res *Result) {
	vm, err := ebpf.New(c.Insns, ebpf.WithMaps(built...))
	if err != nil {
		res.RetvalErr = err.Error()
		if errors.Is(err, bpf.ErrUnknownHelper) {
			res.Retval = RetvalUnsupportedHelper
			res.RetvalCategory, res.RetvalDetail = verifyCategory(c.Insns, err)
			return
		}
		res.Retval = RetvalVerifyRejected
		res.RetvalCategory, res.RetvalDetail = verifyCategory(c.Insns, err)
		return
	}
	r0, err := vm.RunContext(nil, packet())
	if err != nil {
		res.RetvalErr = err.Error()
		classifyRunError(c, err, res)
		return
	}
	got := int32(r0) //nolint:gosec // the kernel compares 32 bits
	res.Got = &got
	if res.WantAny || got == *res.Want {
		res.Retval = RetvalMatch
		return
	}
	// A program that only branches on the context pointer being non-null
	// (it is r1 = 0 here) is not a mismatch: give it a zeroed context and
	// look again.
	if r0, err := vm.RunContext(make([]byte, zeroCtxSize), packet()); err == nil && int32(r0) == *res.Want { //nolint:gosec // 32-bit compare
		res.Retval = RetvalNeedsCtx
		res.RetvalCategory = "ctx-non-null"
		res.RetvalDetail = fmt.Sprintf("returns %d with a non-null context, %d without", *res.Want, got)
		return
	}
	res.Retval = RetvalMismatch
	res.RetvalCategory, res.RetvalDetail = classifyMismatch(c, got)
}

func classifyRunError(c *Case, err error, res *Result) {
	pc, hasPC := pcOf(err)
	idx := -1
	if hasPC {
		idx = slotIndex(c.Insns, pc)
	}
	where := ""
	if idx >= 0 {
		where = fmt.Sprintf("insn %d (%s)", idx, c.Insns[idx])
	}
	switch {
	case errors.Is(err, bpf.ErrUnknownHelper):
		res.Retval = RetvalUnsupportedHelper
		res.RetvalCategory, res.RetvalDetail = "helper-unsupported", where
	case errors.Is(err, bpf.ErrOutOfBounds):
		if idx >= 0 && ctxTaint(c.Insns)[idx] {
			res.Retval = RetvalNeedsCtx
			res.RetvalCategory, res.RetvalDetail = "ctx-access", where
			return
		}
		res.Retval = RetvalError
		res.RetvalCategory, res.RetvalDetail = "out-of-bounds", where
	case errors.Is(err, bpf.ErrInstructionLimit):
		res.Retval = RetvalError
		res.RetvalCategory, res.RetvalDetail = "instruction-limit", where
	case errors.Is(err, bpf.ErrCallDepth):
		res.Retval = RetvalError
		res.RetvalCategory, res.RetvalDetail = "call-depth", where
	case isFault(err):
		res.Retval = RetvalError
		res.RetvalCategory, res.RetvalDetail = "fault", where+": "+err.Error()
	default:
		res.Retval = RetvalInternal
		res.RetvalCategory, res.RetvalDetail = "internal", err.Error()
	}
}

// classifyMismatch guesses the root cause of a wrong return value from what
// the program contains, and falls back to "unclassified".
func classifyMismatch(c *Case, got int32) (category, detail string) {
	for i, in := range c.Insns {
		if in.Op == ebpf.OpLdAbsW || in.Op == ebpf.OpLdAbsH || in.Op == ebpf.OpLdAbsB || in.Op == ebpf.OpLdIndW || in.Op == ebpf.OpLdIndH || in.Op == ebpf.OpLdIndB {
			if in.Imm < 0 {
				return "ld-negative-offset", fmt.Sprintf("insn %d (%s) reads at a negative offset (SKF_LL_OFF, SKF_NET_OFF)", i, in)
			}
		}
	}
	return "unclassified", fmt.Sprintf("got %d", got)
}
