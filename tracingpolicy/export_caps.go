package tracingpolicy

import (
	"strconv"
	"strings"
)

// capNames lists the Linux capabilities by number, as Tetragon's
// CapabilitiesType enum names them (with the CAP_ prefix restored).
var capNames = [...]string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
	"CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
	"CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST",
	"CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
	"CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE",
	"CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD",
	"CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
	"CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF",
	"CAP_CHECKPOINT_RESTORE",
}

// normalizeCap returns the canonical spelling of a capability name:
// upper case with the CAP_ prefix. Tetragon's export spells one capability
// "DAC_OVERRIDE" without it.
func normalizeCap(name string) string {
	name = strings.ToUpper(strings.TrimSpace(name))
	if name == "" || strings.HasPrefix(name, "CAP_") {
		return name
	}

	return "CAP_" + name
}

func normalizeCaps(names []string) []string {
	if len(names) == 0 {
		return nil
	}

	out := make([]string, len(names))
	for i, n := range names {
		out[i] = normalizeCap(n)
	}

	return out
}

// capNumber returns the number of a capability name, in any accepted
// spelling.
func capNumber(name string) (int, bool) {
	name = normalizeCap(name)
	for i, n := range capNames {
		if n == name {
			return i, true
		}
	}

	return 0, false
}

// capsFromMask lists the capabilities set in a bit mask.
func capsFromMask(mask uint64) []string {
	var out []string

	for i, n := range capNames {
		if mask&(1<<uint(i)) != 0 {
			out = append(out, n)
		}
	}

	return out
}

// parseHexMask parses a capability mask exported as a hexadecimal string,
// with or without a 0x prefix.
func parseHexMask(s string) (uint64, bool) {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")

	v, err := strconv.ParseUint(s, 16, 64)

	return v, err == nil
}
