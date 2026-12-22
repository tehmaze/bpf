package distro

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Config is a kernel .config: option names without the CONFIG_ prefix, and
// values as written: "y", "m", a number, or a string with its quotes removed.
// An option that is "is not set" or absent is not in the map.
type Config map[string]string

// ParseConfig reads a kernel .config.
func ParseConfig(r io.Reader) (Config, error) {
	c := Config{}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		name, val, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(name, "CONFIG_") {
			continue
		}
		if q, err := strconv.Unquote(val); err == nil && strings.HasPrefix(val, `"`) {
			val = q
		}
		c[strings.TrimPrefix(name, "CONFIG_")] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(c) == 0 {
		return nil, errors.New("config: no CONFIG_ options found")
	}
	return c, nil
}

// factOptions are the options recorded in a profile: the ones that decide
// which BPF and seccomp features a distro kernel can have, and so explain a
// probe result ("BPF_LIRC_MODE2 is not set"). The order is the order of the
// profile's config block.
var factOptions = []string{
	"BPF", "BPF_SYSCALL", "BPF_JIT", "BPF_JIT_ALWAYS_ON", "BPF_JIT_DEFAULT_ON",
	"BPF_UNPRIV_DEFAULT_OFF", "BPF_LSM", "BPF_EVENTS", "BPF_KPROBE_OVERRIDE",
	"BPF_STREAM_PARSER", "BPF_LIRC_MODE2", "BPFILTER", "BPF_PRELOAD",
	"DEBUG_INFO_BTF", "DEBUG_INFO_BTF_MODULES",
	"CGROUP_BPF", "NET_CLS_BPF", "NET_ACT_BPF", "NET_SCH_INGRESS", "XDP_SOCKETS",
	"LWTUNNEL_BPF", "NETFILTER_BPF_LINK", "SOCK_CGROUP_DATA",
	"KPROBES", "UPROBES", "FPROBE", "FUNCTION_TRACER", "FTRACE_SYSCALLS",
	"DYNAMIC_FTRACE_WITH_DIRECT_CALLS", "KPROBE_EVENTS", "UPROBE_EVENTS",
	"SECCOMP", "SECCOMP_FILTER", "SECURITY", "SECURITY_LOCKDOWN_LSM",
	"CHECKPOINT_RESTORE", "USER_NS", "MODULES",
	"IA32_EMULATION", "X86_X32_ABI", "ARCH_HAS_SYSCALL_WRAPPER",
}

// FactOptions returns the names of the options [Facts] reports.
func FactOptions() []string { return append([]string(nil), factOptions...) }

// Facts picks the options a profile records out of a config. Every fact
// option is present in the result, "" when the config does not set it.
func Facts(c Config) map[string]string {
	out := make(map[string]string, len(factOptions))
	for _, name := range factOptions {
		out[name] = c[name]
	}
	return out
}

// Finding is one config option our boot or probes need that the kernel
// config does not provide.
type Finding struct {
	// Option is the option name without CONFIG_.
	Option string

	// Got is the option's value in the config, "" when it is not set.
	Got string

	// Critical means the guest cannot boot to our init without the option;
	// otherwise a probe or a mount fails and the profile records the
	// feature as absent.
	Critical bool

	// Why says what needs the option.
	Why string
}

// String renders the finding for a report.
func (f Finding) String() string {
	got := f.Got
	if got == "" {
		got = "not set"
	}
	kind := "warning"
	if f.Critical {
		kind = "boot blocker"
	}
	return fmt.Sprintf("%s: CONFIG_%s is %s, needed for %s", kind, f.Option, got, f.Why)
}

// bootNeeds lists what the VM runner needs built in (=y): modules are not
// available, since the guest has only an initramfs with our init. See design
// section 2.4.
var bootNeeds = []Finding{
	{Option: "BLK_DEV_INITRD", Critical: true, Why: "the initramfs"},
	{Option: "TTY", Critical: true, Why: "the serial console"},
	{Option: "BINFMT_ELF", Critical: true, Why: "running the init"},
	{Option: "PROC_FS", Why: "mounting /proc"},
	{Option: "SYSFS", Why: "mounting /sys"},
	{Option: "DEVTMPFS", Why: "mounting /dev"},
	{Option: "TMPFS", Why: "mounting /tmp"},
	{Option: "BPF_SYSCALL", Why: "loading eBPF programs and mounting bpffs"},
	{Option: "BPF_JIT", Why: "the JIT-dependent probes"},
	{Option: "DEBUG_INFO_BTF", Why: "vmlinux BTF for tracing and LSM probes"},
	{Option: "DEBUG_FS", Why: "mounting debugfs"},
	{Option: "TRACING", Why: "mounting tracefs"},
	{Option: "CGROUPS", Why: "mounting cgroup2"},
	{Option: "SECCOMP_FILTER", Why: "loading seccomp filters"},
	{Option: "FTRACE_SYSCALLS", Why: "syscall presence by tracepoint"},
}

// serialNeeds are the options of the serial console, which differs per
// architecture.
var serialNeeds = map[bool][]Finding{
	false: {
		{Option: "SERIAL_8250", Critical: true, Why: "the serial console"},
		{Option: "SERIAL_8250_CONSOLE", Critical: true, Why: "the serial console"},
	},
	true: { // arm64
		{Option: "SERIAL_AMBA_PL011", Critical: true, Why: "the serial console"},
		{Option: "SERIAL_AMBA_PL011_CONSOLE", Critical: true, Why: "the serial console"},
	},
}

// CheckBoot returns what the config lacks of the options the VM runner needs
// built in, critical ones first. An empty result means the kernel should boot
// to our init and run the probes.
func CheckBoot(c Config) []Finding {
	var crit, warn []Finding
	for _, n := range slices.Concat(bootNeeds, serialNeeds[c["ARM64"] == "y"]) {
		if v := c[n.Option]; v != "y" {
			n.Got = v
			if n.Critical {
				crit = append(crit, n)
			} else {
				warn = append(warn, n)
			}
		}
	}
	return append(crit, warn...)
}
