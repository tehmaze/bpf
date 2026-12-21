package ebpf

import (
	"errors"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// lockedIncrement looks up key 0 of map 0 (a value of 8 bytes: a spin lock,
// then a counter), takes the lock, adds 1 to the counter with plain loads
// and stores, releases the lock and returns the counter. between holds
// instructions that run while the lock is held, with the value in r6.
func lockedIncrement(between ...Instruction) []Instruction {
	return prog(
		st(SizeW, R10, -4, 0),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		movX(R6, R0),
		movX(R1, R6),
		callH(HelperSpinLock),
		ldx(SizeW, R7, R6, 4),
		alu64K(ALUAdd, R7, 1),
		stx(SizeW, R6, R7, 4),
		between,
		movX(R1, R6),
		callH(HelperSpinUnlock),
		movX(R0, R7),
		exit(),
	)
}

func runLockProg(t *testing.T, m maps.Map, insns []Instruction) uint64 {
	t.Helper()
	vm, err := New(insns, WithMaps(m))
	if err != nil {
		t.Fatal(err)
	}
	r, err := vm.Run(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSpinLockLocksAndUnlocks(t *testing.T) {
	m := maps.NewArray(8, 1)
	if got := runLockProg(t, m, lockedIncrement()); got != 1 {
		t.Errorf("counter = %d, want 1", got)
	}
	if got := runLockProg(t, m, lockedIncrement()); got != 2 {
		t.Errorf("counter = %d, want 2", got)
	}
	if v := m.Get(0); v[0] != 0 || v[1] != 0 || v[2] != 0 || v[3] != 0 {
		t.Errorf("lock word after unlock = %v, want zero", v[:4])
	}

	// Inside the critical section the word reads 1.
	held := lockedIncrement(ldx(SizeW, R7, R6, 0))
	if got := runLockProg(t, m, held); got != 1 {
		t.Errorf("lock word while held = %d, want 1", got)
	}
}

func TestSpinLockReturnsZero(t *testing.T) {
	m := maps.NewArray(8, 1)
	insns := prog(
		st(SizeW, R10, -4, 0),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		movX(R6, R0),
		movX(R1, R6),
		callH(HelperSpinLock),
		movX(R7, R0),
		movX(R1, R6),
		callH(HelperSpinUnlock),
		alu64X(ALUAdd, R7, R0),
		movX(R0, R7),
		exit(),
	)
	if got := runLockProg(t, m, insns); got != 0 {
		t.Errorf("= %d, want 0", got)
	}
}

func TestSpinLockTwiceFailsTheRun(t *testing.T) {
	insns := prog(
		st(SizeW, R10, -4, 0),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		movX(R6, R0),
		movX(R1, R6),
		callH(HelperSpinLock),
		movX(R1, R6),
		callH(HelperSpinLock),
		movK(R0, 0),
		exit(),
	)
	vm, err := New(insns, WithMaps(maps.NewArray(8, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("err = %v, want ErrInvalidProgram", err)
	}
}

func TestSpinLockBadPointer(t *testing.T) {
	for name, insns := range map[string][]Instruction{
		"NULL": prog(movK(R1, 0), callH(HelperSpinLock), exit()),
		"past the value": prog(
			st(SizeW, R10, -4, 0), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4),
			callH(HelperMapLookupElem), movX(R1, R0), alu64K(ALUAdd, R1, 6), callH(HelperSpinLock), exit()),
	} {
		t.Run(name, func(t *testing.T) {
			vm, err := New(insns, WithMaps(maps.NewArray(8, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrOutOfBounds) {
				t.Errorf("err = %v, want ErrOutOfBounds", err)
			}
		})
	}
}

func TestSpinLockExcludesConcurrentRuns(t *testing.T) {
	const workers, runs = 8, 200
	m := maps.NewArray(8, 1)
	var wg sync.WaitGroup
	for range workers {
		vm, err := New(lockedIncrement(), WithMaps(m))
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range runs {
				if _, err := vm.Run(nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := u64(m.Get(0)) >> 32; got != workers*runs {
		t.Errorf("counter = %d, want %d", got, workers*runs)
	}
}
