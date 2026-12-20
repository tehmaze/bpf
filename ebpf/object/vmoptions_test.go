package object

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestSlotVMOptions checks that the program a prog array slot holds is made
// with the options the caller gave: tail_kfunc calls a strong kfunc, so it
// can only be made, and the tail call into it only succeeds, when the kfunc
// is bound. tail_entry returns 1 when the tail call fails.
func TestSlotVMOptions(t *testing.T) {
	kfuncs := ebpf.WithKfuncs(fixtureKfuncs())
	for _, endian := range []string{"bpfel", "bpfeb"} {
		t.Run(endian, func(t *testing.T) {
			tests := []struct {
				name     string
				load     []Option
				call     []ebpf.Option
				want     uint64
				slotErrs bool
			}{
				{"unbound", nil, nil, 1, true},
				{"WithVMOptions", []Option{WithVMOptions(kfuncs)}, nil, 42, false},
				{"NewVM options", nil, []ebpf.Option{kfuncs}, 42, false},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					c, err := LoadFile(objectDir+"/tailcall."+endian+".o", tt.load...)
					if err != nil {
						t.Fatal(err)
					}
					vm, err := c.NewVM("tail_entry", tt.call...)
					if err != nil {
						t.Fatal(err)
					}
					got, err := vm.Run(make([]byte, 64))
					if err != nil {
						t.Fatal(err)
					}
					if got != tt.want {
						t.Errorf("tail_entry = %d, want %d", got, tt.want)
					}

					// NewMaps fills the slot the same way.
					ms, err := c.NewMaps(tt.call...)
					if (err != nil) != tt.slotErrs {
						t.Errorf("NewMaps error = %v, want an error: %v", err, tt.slotErrs)
					}
					pa := ms[mapIndexOf(t, c, "tail_progs")].(*maps.ProgArray)
					if got := pa.Get(0) != nil; got == tt.slotErrs {
						t.Errorf("slot 0 filled = %v, want %v", got, !tt.slotErrs)
					}
				})
			}
		})
	}
}
