package ciliumdiff

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/object"
)

// Var is a global variable of the object and the value a scenario gives it,
// as [Assign.Value] describes it. The loader of the object sets such
// variables before it creates the maps, as Cilium's agent does for the
// "__config_" variables of .rodata.config.
type Var struct {
	Name  string
	Value any
}

// Config is the list of variables a scenario sets. Variables that it does not
// name keep the value the object was compiled with.
type Config []Var

// Apply sets every variable of the config on coll, in order, before its maps
// are created. The value is laid out from the BTF type of the variable, so
// it may be a [BE16], a [net/netip.Addr] or a [net.HardwareAddr] as well as
// an integer; its size must be the variable's. Apply stops at the first
// error, which names the variable. A variable the object does not have is an
// error too, unless skip is not nil: then it is passed the name and left out,
// for the same plan over objects of different releases.
func (c Config) Apply(coll *object.Collection, skip func(name string)) error {
	f := NewFields(coll.BTF)
	for _, x := range c {
		v, err := coll.Variable(x.Name)
		if err != nil && skip != nil && errors.Is(err, object.ErrUnknownVariable) {
			skip(x.Name)
			continue
		}
		if err != nil {
			return fmt.Errorf("variable %s: %w", x.Name, err)
		}
		raw, ok := x.Value.([]byte)
		if !ok {
			if v.Type == 0 {
				return fmt.Errorf("variable %s: the object has no BTF type for it, give bytes", x.Name)
			}
			if raw, err = f.Encode(v.Type, Set("", x.Value)); err != nil {
				return fmt.Errorf("variable %s: %w", x.Name, err)
			}
		}
		if err := v.Set(raw); err != nil {
			return fmt.Errorf("variable %s: %w", x.Name, err)
		}
	}
	return nil
}
