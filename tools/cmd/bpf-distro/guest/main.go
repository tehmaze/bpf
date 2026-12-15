package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	rel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	fmt.Printf("guest: release %s\n", strings.TrimSpace(string(rel)))
	for _, f := range []struct{ name, path string }{
		{"vmlinux-btf", "/sys/kernel/btf/vmlinux"},
		{"bpffs", "/sys/fs/bpf"},
		{"tracefs-syscalls", "/sys/kernel/tracing/events/syscalls"},
		{"cgroup2", "/sys/fs/cgroup/cgroup.controllers"},
	} {
		_, err := os.Stat(f.path)
		fmt.Printf("guest: %s %v\n", f.name, err == nil)
	}
	if b, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail"); err == nil {
		fmt.Printf("guest: seccomp-actions %s\n", strings.TrimSpace(string(b)))
	}
}
