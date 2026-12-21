package tetragondiff

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"strings"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// KernelConfig reads the options of the running kernel from /proc/config.gz,
// by name ("CONFIG_USER_NS" is "y"). It is nil when the kernel does not expose
// its configuration.
func KernelConfig() map[string]string {
	f, err := os.Open("/proc/config.gz")
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	defer func() { _ = zr.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok && strings.HasPrefix(k, "CONFIG_") {
			out[k] = v
		}
	}
	return out
}

// ConfigOption says how the configuration sets name: "y", "m", the value, or
// "not set". ok is false when the configuration is not available.
func ConfigOption(cfg map[string]string, name string) (value string, ok bool) {
	if cfg == nil {
		return "", false
	}
	if v, set := cfg[name]; set {
		return v, true
	}
	return "not set", true
}

// modelMembers are the members of kernel structs that the machine fills in to
// model a task, by struct. Their names and types differ between kernel
// releases: kernel_cap_t is a struct of two u32 before 6.3 and a u64 after,
// and struct mm_struct lost user_ns in 7.1.
var modelMembers = []struct{ Struct, Path string }{
	{"mm_struct", "user_ns"},
	{"cred", "user_ns"},
	{"cred", "cap_permitted.val"},
	{"cred", "cap_permitted.cap[0]"},
}

// DescribeKernel says, for the BTF of a kernel, whether the members the
// machine models are there, at any depth through anonymous structs and unions,
// with their offset and BTF type, and what the kernel configuration says about
// user namespaces.
func DescribeKernel(spec *btf.Spec, cfg map[string]string) []string {
	var out []string
	k := ctx.NewKernel(spec)
	for _, m := range modelMembers {
		o, err := k.Alloc(m.Struct)
		if err != nil {
			out = append(out, fmt.Sprintf("struct %s: %v", m.Struct, err))
			continue
		}
		off, err := o.Offset(m.Path)
		if err != nil {
			out = append(out, fmt.Sprintf("struct %s has no member %s", m.Struct, m.Path))
			continue
		}
		out = append(out, fmt.Sprintf("struct %s has member %s at offset %d", m.Struct, m.Path, off))
	}
	if v, ok := ConfigOption(cfg, "CONFIG_USER_NS"); ok {
		out = append(out, "CONFIG_USER_NS: "+v)
	} else {
		out = append(out, "the kernel exposes no /proc/config.gz")
	}
	return out
}
