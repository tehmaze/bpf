package main

import (
	"bytes"
	"debug/elf"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// addBTF reads the values of -btf, each FILE or NAME=FILE, into the targets
// they are for.
func addBTF(values []string, targets []*target) error {
	for _, v := range values {
		name, file, named := strings.Cut(v, "=")

		var t *target

		switch {
		case named:
			want, err := parseTarget(name)
			if err != nil {
				return err
			}

			i := slices.IndexFunc(targets, func(t *target) bool { return t.Name == want.Name })
			if i < 0 {
				return fmt.Errorf("%s: %s is not one of the kernels to judge for", v, want.Name)
			}

			t = targets[i]
		case len(targets) > 1:
			return fmt.Errorf("%s: name the kernel of the file, as in %s=%s", v, targets[0].Name, v)
		default:
			t, file = targets[0], v
		}

		if t.btf != nil {
			return fmt.Errorf("%s: a second file for %s", v, t.Name)
		}

		spec, err := btf.LoadFile(file)
		if err != nil {
			return err
		}

		t.BTF, t.btf = file, spec
		t.BTFWarning = foreignBTF(file, spec, t)
	}

	return nil
}

// foreignBTF says why the BTF in file may not be that of the kernel t, or
// returns "" when nothing shows it. BTF does not name its kernel, but a vmlinux does,
// and the enumerations of the BPF interface grow with the releases.
func foreignBTF(file string, spec *btf.Spec, t *target) string {
	if release := vmlinuxRelease(file); release != "" && !sameKernel(release, t) {
		return "the file is from Linux " + release
	}

	return missingEnumerator(spec, t)
}

var (
	linuxBanner = regexp.MustCompile(`Linux version (\S+) \(`)

	// elTag is the part of a RHEL release string that names the minor
	// release.
	elTag = regexp.MustCompile(`\.el[0-9_]+`)
)

// vmlinuxRelease returns what uname -r prints on the kernel in the ELF file,
// or "" when the file does not say.
func vmlinuxRelease(file string) string {
	f, err := elf.Open(file)
	if err != nil {
		return ""
	}

	defer func() { _ = f.Close() }()

	s := f.Section(".rodata")
	if s == nil {
		return ""
	}

	data, err := s.Data()
	if err != nil {
		return ""
	}

	for i := 0; ; i++ {
		j := bytes.Index(data[i:], []byte("Linux version "))
		if j < 0 {
			return ""
		}

		i += j

		if m := linuxBanner.FindSubmatch(data[i:min(len(data), i+256)]); m != nil {
			return string(m[1])
		}
	}
}

// sameKernel reports whether release can be that of the kernel t: the same
// mainline release, and for RHEL also the same minor release.
func sameKernel(release string, t *target) bool {
	v, err := bpf.ParseKernelVersion(release)
	if err != nil {
		return true
	}

	return v == t.Rules && (t.Release == "" || elTag.FindString(release) == elTag.FindString(t.Release))
}

// missingEnumerator compares the helpers and the program, map and attach types
// that spec enumerates with those that the kernel t has. It returns the first
// difference that BTF of t cannot have, or "".
func missingEnumerator(spec *btf.Spec, t *target) string {
	compared := false

	for _, e := range []struct {
		first, what string
		has         func(uint64) kernel.State
	}{
		{"BPF_FUNC_unspec", "helper", func(v uint64) kernel.State { return t.set.Helper(int32(v)) }},
		{"BPF_PROG_TYPE_UNSPEC", "program type", func(v uint64) kernel.State { return t.set.ProgramType(progs.Type(v)) }},
		{"BPF_MAP_TYPE_UNSPEC", "map type", func(v uint64) kernel.State { return t.set.MapType(maps.Type(v)) }},
		{"BPF_CGROUP_INET_INGRESS", "attach type", func(v uint64) kernel.State { return anyAttachType(t.set, progs.AttachType(v)) }},
	} {
		names := enumerators(spec, e.first)
		if len(names) == 0 {
			continue
		}

		compared = true

		// The enumerations have no gaps, and none has come near this size.
		for v := range uint64(1024) {
			name, listed := names[v]

			switch state := e.has(v); {
			case state == kernel.Present && !listed:
				return fmt.Sprintf("it lacks %s %d, which %s has", e.what, v, t.Name)
			case state == kernel.Absent && listed && t.Release == "":
				// A distribution kernel may enumerate what its
				// configuration leaves out.
				return fmt.Sprintf("it has %s, which %s lacks", name, t.Name)
			}
		}
	}

	if !compared {
		return "nothing in it shows which kernel it is from"
	}

	return ""
}

// lastProgType bounds the search of anyAttachType, with room for new types.
const lastProgType progs.Type = 63

// anyAttachType is the state of attach type a over all program types.
func anyAttachType(set *kernel.Set, a progs.AttachType) kernel.State {
	state := kernel.Absent

	for t := progs.TypeUnspec + 1; t <= lastProgType; t++ {
		switch set.AttachType(t, a) {
		case kernel.Present:
			return kernel.Present
		case kernel.Unknown:
			state = kernel.Unknown
		}
	}

	return state
}

// enumerators returns the names of the enumeration that starts with the
// enumerator first, by value.
func enumerators(spec *btf.Spec, first string) map[uint64]string {
	for i := range spec.Types {
		enums := spec.Types[i].Enums
		if len(enums) == 0 || enums[0].Name != first {
			continue
		}

		out := map[uint64]string{}

		for _, e := range enums {
			if !strings.HasPrefix(e.Name, "__") { // __MAX_BPF_PROG_TYPE and such
				out[e.Value] = e.Name
			}
		}

		return out
	}

	return nil
}
