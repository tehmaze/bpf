package seccomp_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/seccomp"
)

// ParseSystemd reads the seccomp directives of a unit and returns the policy
// systemd's filters amount to; here a deny list on systemd 252.
func ExampleParseSystemd() {
	unit := []byte(`
[Service]
SystemCallFilter=~@mount ptrace:EACCES
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
`)

	p, err := seccomp.ParseSystemd(unit, seccomp.SystemdOptions{Release: 252})
	if err != nil {
		log.Fatal(err)
	}

	for _, name := range []string{"read", "mount", "ptrace"} {
		nr, _ := seccomp.ArchX86_64.Syscall(name)
		fmt.Println(name, p.Evaluate(seccomp.ArchX86_64, &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}))
	}

	i386, _ := seccomp.ArchI386.Syscall("read")
	fmt.Println("read via i386", p.Evaluate(seccomp.ArchI386, &seccomp.Data{NR: i386, Arch: seccomp.ArchI386.AuditArch()}))

	// Output:
	// read ALLOW
	// mount ERRNO(1)
	// ptrace ERRNO(13)
	// read via i386 KILL_THREAD
}

// MarshalSystemd writes a policy as a drop-in. Argument conditions and the
// other things systemd cannot say fail with ErrNotRepresentable.
func ExamplePolicy_MarshalSystemd() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32, seccomp.ArchI386},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "openat", Action: seccomp.ActAllow},
			{Syscall: "close", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow}, // systemd 256 and later always allows write
		},
	}

	// An allow list in systemd always has the calls of @default, so the
	// policy must allow them too (a policy that denies one gets a ~ line
	// that takes it out again, and a service that cannot execve).
	base, err := seccomp.SystemdGroup(257, "@default")
	if err != nil {
		log.Fatal(err)
	}

	for _, name := range base {
		p.Rules = append(p.Rules, seccomp.Rule{Syscall: name, Action: seccomp.ActAllow})
	}

	out, err := p.MarshalSystemd(seccomp.SystemdOptions{Release: 257, Comment: "example"})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Print(string(out))

	// Output:
	// # example
	// [Service]
	// SystemCallArchitectures=
	// SystemCallFilter=
	// SystemCallFilter=close openat read write
	// SystemCallErrorNumber=EPERM
	// SystemCallLog=
}

func ExampleSystemdBehaviorOf() {
	for _, release := range []int{245, 255, 256} {
		b, err := seccomp.SystemdBehaviorOf(release)
		if err != nil {
			fmt.Println(err)

			return
		}

		fmt.Printf("%d: log=%t kill=%t enosys=%t known=%q exempt=%v\n",
			b.Release, b.SystemCallLog, b.KillSuffix, b.UnknownCallsENOSYS, b.KnownGroup, b.ExemptCalls)
	}

	// Output:
	// 245: log=false kill=false enosys=false known="" exempt=[]
	// 255: log=true kill=true enosys=true known="@known" exempt=[]
	// 256: log=true kill=true enosys=true known="@known" exempt=[write]
}

// Build selects a distribution's table of a release: RHEL 9 and its clones
// run systemd 252 with groups of their own.
func ExampleSystemdOptions_build() {
	unit := []byte("[Service]\nSystemCallFilter=@system-service\nSystemCallErrorNumber=EPERM\n")

	for _, build := range []string{"", "el9"} {
		p, err := seccomp.ParseSystemd(unit, seccomp.SystemdOptions{Release: 252, Build: build})
		if err != nil {
			log.Fatal(err)
		}

		nr, _ := seccomp.ArchX86_64.Syscall("futex_waitv")
		fmt.Printf("build %q: futex_waitv %v\n", build, p.Evaluate(seccomp.ArchX86_64, &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}))
	}

	// Output:
	// build "": futex_waitv ALLOW
	// build "el9": futex_waitv ERRNO(1)
}

// ParseSystemdGroups reads the output of systemd-analyze syscall-filter on the
// host that will read the drop-in, and SystemdOptions.GroupTable makes the
// groups of that systemd mean what that output says, whatever the
// distribution or patch level.
func ExampleParseSystemdGroups() {
	listing := []byte(`@default
    # System calls that are always permitted
    execve
    exit

@file-system
    # Common file system calls
    @default
    open
    read
`)

	table, err := seccomp.ParseSystemdGroups(listing)
	if err != nil {
		log.Fatal(err)
	}

	names, _ := table.Group("@file-system")
	fmt.Println(table.Groups(), names)

	// The group table of the host replaces the built-in one.
	p, err := seccomp.ParseSystemd(
		[]byte("[Service]\nSystemCallFilter=@file-system\n"),
		seccomp.SystemdOptions{Release: 252, GroupTable: table},
	)
	if err != nil {
		log.Fatal(err)
	}

	for _, name := range []string{"open", "write"} {
		nr, _ := seccomp.ArchX86_64.Syscall(name)
		fmt.Println(name, p.Evaluate(seccomp.ArchX86_64, &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}))
	}

	// Output:
	// [@default @file-system] [execve exit open read]
	// open ALLOW
	// write KILL_PROCESS
}
