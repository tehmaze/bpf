package seccomp_test

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// recipeVerdict names an action for the examples.
func recipeVerdict(a seccomp.Action) string {
	switch a.Kind() {
	case seccomp.ActAllow:
		return "allow"
	case seccomp.ActErrnoBase:
		return fmt.Sprintf("errno %d", a.Data())
	}
	return a.String()
}

// recipeDigest encodes a program with a fixed byte order and hashes it.
func recipeDigest(prog []cbpf.RawInstruction) [sha256.Size]byte {
	var buf []byte
	for _, in := range prog {
		buf = binary.LittleEndian.AppendUint16(buf, in.Op)
		buf = append(buf, in.Jt, in.Jf)
		buf = binary.LittleEndian.AppendUint32(buf, in.K)
	}
	return sha256.Sum256(buf)
}

// A table for a target kernel starts from the built-in one and adds the calls
// the target has that the built-in table lacks. Numbers outside the table fail
// with ENOSYS.
func ExampleNewSyscallTable() {
	table := map[seccomp.Arch]map[string]int32{seccomp.ArchX86_64: {}}
	for name, nr := range seccomp.DefaultSyscalls().All(seccomp.ArchX86_64) {
		table[seccomp.ArchX86_64][name] = nr
	}
	table[seccomp.ArchX86_64]["nr_471"] = 471
	syscalls, err := seccomp.NewSyscallTable(table)
	if err != nil {
		fmt.Println(err)
		return
	}

	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "ptrace", Action: seccomp.ActErrno(1)},
			{Syscall: "nr_471", Action: seccomp.ActErrno(1)},
		},
	}
	prog, err := p.CompileWith(seccomp.CompileOptions{
		Syscalls:           syscalls,
		UnknownSyscalls:    seccomp.UnknownSyscallsNotInTable,
		UnresolvedSyscalls: seccomp.UnresolvedError,
		ByteOrder:          binary.LittleEndian,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, c := range []struct {
		what string
		nr   int32
	}{
		{"ptrace, ruled", 101},
		{"nr_471, ruled", 471},
		{"read, in the table", 0},
		{"1000, not in the table", 1000},
	} {
		a, _ := f.Run(seccomp.ArchX86_64.Data(c.nr))
		fmt.Printf("%s: %s\n", c.what, recipeVerdict(a))
	}
	// Output:
	// ptrace, ruled: errno 1
	// nr_471, ruled: errno 1
	// read, in the table: allow
	// 1000, not in the table: errno 38
}

// With UnresolvedError a name missing on an architecture the rule applies to
// is an error. Rule.Arches limits the rule to the architectures that have the
// call.
func ExampleUnresolvedSyscallError() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules:         []seccomp.Rule{{Syscall: "open", Action: seccomp.ActAllow}},
	}
	opts := seccomp.CompileOptions{UnresolvedSyscalls: seccomp.UnresolvedError}
	_, err := p.CompileWith(opts)
	var ue *seccomp.UnresolvedSyscallError
	if errors.As(err, &ue) {
		fmt.Printf("rule %d: %s does not resolve on %v\n", ue.Rule, ue.Syscall, ue.Arch)
	}

	p.Rules[0].Arches = []seccomp.Arch{seccomp.ArchX86_64}
	_, err = p.CompileWith(opts)
	fmt.Println(err)
	// Output:
	// rule 0: open does not resolve on aarch64
	// <nil>
}

// The report lists a rule that repeats another and a rule that another rule
// overrides.
func ExampleReport() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "read", Action: seccomp.ActErrno(5)},
		},
	}
	_, rep, err := p.CompileReport(seccomp.CompileOptions{})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, d := range rep.Duplicates {
		fmt.Printf("rule %d repeats rule %d\n", d.Rule, d.Other)
	}
	for _, s := range rep.Shadowed {
		fmt.Printf("rule %d never decides: rule %d wins\n", s.Rule, s.Other)
	}
	// Output:
	// rule 1 repeats rule 0
	// rule 2 never decides: rule 3 wins
}

// A pointer argument is compared as a whole 64-bit value: OpEqual with 0 tests
// for NULL and OpNotEqual with 0 for a non-NULL pointer.
func ExampleCond_pointer() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			// execve with argv == NULL
			{Syscall: "execve", Action: seccomp.ActErrno(22), Conds: []seccomp.Cond{
				{Arg: 1, Op: seccomp.OpEqual, Value: 0},
			}},
			// sendto with an explicit destination address
			{Syscall: "sendto", Action: seccomp.ActErrno(1), Conds: []seccomp.Cond{
				{Arg: 4, Op: seccomp.OpNotEqual, Value: 0},
			}},
		},
	}
	execve, _ := seccomp.ArchX86_64.Syscall("execve")
	sendto, _ := seccomp.ArchX86_64.Syscall("sendto")
	for _, c := range []struct {
		what string
		d    *seccomp.Data
	}{
		{"execve, argv NULL", seccomp.ArchX86_64.Data(execve, 0x1000, 0, 0x3000)},
		{"execve, argv set", seccomp.ArchX86_64.Data(execve, 0x1000, 0x2000, 0x3000)},
		{"sendto, no address", seccomp.ArchX86_64.Data(sendto, 3, 0x1000, 16, 0, 0)},
		{"sendto, address", seccomp.ArchX86_64.Data(sendto, 3, 0x1000, 16, 0, 0x2000)},
	} {
		fmt.Printf("%s: %s\n", c.what, recipeVerdict(p.Evaluate(seccomp.ArchX86_64, c.d)))
	}
	// Output:
	// execve, argv NULL: errno 22
	// execve, argv set: allow
	// sendto, no address: allow
	// sendto, address: errno 1
}

// AT_FDCWD is the int -100. A width-32 condition matches it whether the
// register holds the sign-extended value or only the low 32 bits.
func ExampleCond_width() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{{
			Syscall: "openat",
			Action:  seccomp.ActErrno(1),
			Conds:   []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 0xffffff9c, Width: 32}},
		}},
	}
	nr, _ := seccomp.ArchX86_64.Syscall("openat")
	for _, fd := range []uint64{0xffffffffffffff9c, 0x00000000ffffff9c, 3} {
		a := p.Evaluate(seccomp.ArchX86_64, seccomp.ArchX86_64.Data(nr, fd))
		fmt.Printf("%#016x: %s\n", fd, recipeVerdict(a))
	}
	// Output:
	// 0xffffffffffffff9c: errno 1
	// 0x00000000ffffff9c: errno 1
	// 0x0000000000000003: allow
}

// To match any of several values, write one rule per value. Rules with the
// same action do not interfere.
func ExampleCond_anyOf() {
	rule := func(family uint64) seccomp.Rule {
		return seccomp.Rule{
			Syscall: "socket",
			Action:  seccomp.ActErrno(97),
			Conds:   []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: family, Width: 32}},
		}
	}
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules:         []seccomp.Rule{rule(16), rule(17)}, // AF_NETLINK, AF_PACKET
	}
	nr, _ := seccomp.ArchX86_64.Syscall("socket")
	for _, family := range []uint64{1, 2, 16, 17} {
		a := p.Evaluate(seccomp.ArchX86_64, seccomp.ArchX86_64.Data(nr, family))
		fmt.Printf("family %d: %s\n", family, recipeVerdict(a))
	}
	// Output:
	// family 1: allow
	// family 2: allow
	// family 16: errno 97
	// family 17: errno 97
}

// The raw clone system call takes child_tid before tls on x86-64 and tls
// before child_tid on arm64 (clone(2)), so the same condition sits at
// different argument indexes.
func ExampleRule_perArchitectureArgument() {
	noTLS := func(arch seccomp.Arch, arg uint8) seccomp.Rule {
		return seccomp.Rule{
			Syscall: "clone",
			Action:  seccomp.ActErrno(1),
			Conds:   []seccomp.Cond{{Arg: arg, Op: seccomp.OpNotEqual, Value: 0}},
			Arches:  []seccomp.Arch{arch},
		}
	}
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			noTLS(seccomp.ArchX86_64, 4),  // flags, stack, parent_tid, child_tid, tls
			noTLS(seccomp.ArchAARCH64, 3), // flags, stack, parent_tid, tls, child_tid
		},
	}
	const ptr = 0x7000
	for _, c := range []struct {
		arch seccomp.Arch
		pos  int
		what string
	}{
		{seccomp.ArchX86_64, 3, "child_tid"},
		{seccomp.ArchX86_64, 4, "tls"},
		{seccomp.ArchAARCH64, 3, "tls"},
		{seccomp.ArchAARCH64, 4, "child_tid"},
	} {
		nr, _ := c.arch.Syscall("clone")
		args := make([]uint64, 5)
		args[c.pos] = ptr
		a := p.Evaluate(c.arch, c.arch.Data(nr, args...))
		fmt.Printf("%v, %s set: %s\n", c.arch, c.what, recipeVerdict(a))
	}
	// Output:
	// x86_64, child_tid set: allow
	// x86_64, tls set: errno 1
	// aarch64, tls set: errno 1
	// aarch64, child_tid set: allow
}

// A compiled program is a function of the policy, the table and the options.
// Compiling the rules in another order gives the same bytes, so a digest of
// the encoded program identifies it.
func ExamplePolicy_CompileWith_digest() {
	rules := []seccomp.Rule{
		{Syscall: "ptrace", Action: seccomp.ActErrno(1)},
		{Syscall: "mount", Action: seccomp.ActErrno(1)},
		{Syscall: "reboot", Action: seccomp.ActKillProcess},
	}
	compile := func(rules []seccomp.Rule) [sha256.Size]byte {
		p := &seccomp.Policy{
			DefaultAction: seccomp.ActAllow,
			Arches:        []seccomp.Arch{seccomp.ArchX86_64},
			Rules:         rules,
		}
		prog, err := p.CompileWith(seccomp.CompileOptions{ByteOrder: binary.LittleEndian})
		if err != nil {
			panic(err)
		}
		return recipeDigest(prog)
	}
	a := compile(rules)
	reordered := []seccomp.Rule{rules[2], rules[0], rules[1]}
	fmt.Println("same digest:", compile(reordered) == a)
	fmt.Println("digest bytes:", len(a))
	// Output:
	// same digest: true
	// digest bytes: 32
}

// Equivalent compares two programs. The optimized and the unoptimized
// program agree; a changed rule gives an input on which they differ.
func ExampleEquivalent() {
	policy := func(errno uint16) *seccomp.Policy {
		return &seccomp.Policy{
			DefaultAction: seccomp.ActAllow,
			Arches:        []seccomp.Arch{seccomp.ArchX86_64},
			Rules: []seccomp.Rule{
				{Syscall: "ptrace", Action: seccomp.ActErrno(errno)},
				{Syscall: "mount", Action: seccomp.ActErrno(1)},
			},
		}
	}
	compile := func(p *seccomp.Policy, noOpt bool) []cbpf.RawInstruction {
		prog, err := p.CompileWith(seccomp.CompileOptions{
			ByteOrder:  binary.LittleEndian,
			NoOptimize: noOpt,
		})
		if err != nil {
			panic(err)
		}
		return prog
	}
	ok, _, err := seccomp.Equivalent(compile(policy(1), false), compile(policy(1), true))
	fmt.Println(ok, err)

	ok, w, err := seccomp.Equivalent(compile(policy(1), false), compile(policy(2), false))
	if err != nil {
		fmt.Println(err)
		return
	}
	name, _ := seccomp.DefaultSyscalls().Name(seccomp.ArchX86_64, w.NR)
	fmt.Println(ok, w.Arch == seccomp.ArchX86_64.AuditArch(), name)
	// Output:
	// true <nil>
	// false true ptrace
}

// A process runs every filter it has. CombineVerdicts folds their verdicts the
// way the kernel does, oldest filter first.
func ExampleCombineVerdicts() {
	compile := func(p *seccomp.Policy) *seccomp.Filter {
		prog, err := p.CompileWith(seccomp.CompileOptions{ByteOrder: binary.LittleEndian})
		if err != nil {
			panic(err)
		}
		f, err := seccomp.NewFilter(prog, binary.LittleEndian)
		if err != nil {
			panic(err)
		}
		return f
	}
	arches := []seccomp.Arch{seccomp.ArchX86_64}
	filters := []*seccomp.Filter{
		compile(&seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: arches,
			Rules: []seccomp.Rule{{Syscall: "ptrace", Action: seccomp.ActErrno(1)}}}),
		compile(&seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: arches,
			Rules: []seccomp.Rule{
				{Syscall: "ptrace", Action: seccomp.ActErrno(13)},
				{Syscall: "reboot", Action: seccomp.ActKillProcess},
			}}),
	}
	for _, name := range []string{"read", "ptrace", "reboot"} {
		nr, _ := seccomp.ArchX86_64.Syscall(name)
		d := seccomp.ArchX86_64.Data(nr)
		var verdicts []seccomp.Action
		for _, f := range filters {
			a, err := f.Run(d)
			if err != nil {
				panic(err)
			}
			verdicts = append(verdicts, a)
		}
		fmt.Printf("%s: %s\n", name, recipeVerdict(seccomp.CombineVerdicts(verdicts...)))
	}
	// Output:
	// read: allow
	// ptrace: errno 13
	// reboot: KILL_PROCESS
}

// An Evaluator replays calls against a policy and says which rule decided.
func ExamplePolicy_Evaluator() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
		},
	}
	ev, err := p.Evaluator(seccomp.CompileOptions{
		UnknownSyscalls: seccomp.UnknownSyscallsNotInTable,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, c := range []struct {
		arch seccomp.Arch
		nr   int32
	}{
		{seccomp.ArchX86_64, 1},    // write
		{seccomp.ArchX86_64, 2},    // open
		{seccomp.ArchX86_64, 1000}, // not in the table
		{seccomp.ArchAARCH64, 0},   // not in Policy.Arches
	} {
		dec := ev.Evaluate(c.arch, c.arch.Data(c.nr))
		fmt.Printf("%v %d: %s, %v, rule %d\n", c.arch, c.nr, recipeVerdict(dec.Action), dec.Source, dec.Rule)
	}
	// Output:
	// x86_64 1: allow, rule, rule 1
	// x86_64 2: errno 1, default, rule -1
	// x86_64 1000: errno 38, unknown, rule -1
	// aarch64 0: KILL_THREAD, bad-arch, rule -1
}
