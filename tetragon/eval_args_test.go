package tetragon

import (
	"strings"
	"testing"
)

func TestNumericOperators(t *testing.T) {
	big := uint64(1) << 40

	tests := []struct {
		name string
		typ  string
		op   Operator
		vals []string
		obs  Value
		want bool
	}{
		{"int equal", "int", OpEqual, []string{"4"}, vInt(4), true},
		{"int equal any of", "int", OpEqual, []string{"1", "4"}, vInt(4), true},
		{"int equal miss", "int", OpEqual, []string{"1", "2"}, vInt(4), false},
		{"int hex", "int", OpEqual, []string{"0x10"}, vInt(16), true},
		{"int octal", "int", OpEqual, []string{"010"}, vInt(8), true},
		{"int notequal all", "int", OpNotEqual, []string{"1", "2"}, vInt(4), true},
		{"int notequal hit", "int", OpNotEqual, []string{"1", "4"}, vInt(4), false},
		{"int gt signed", "int", OpGreaterThan, []string{"-1"}, vInt(0), true},
		{"int lt signed", "int", OpLessThan, []string{"0"}, vInt(-5), true},
		{"int mask", "int", OpMask, []string{"2"}, vInt(6), true},
		{"int mask miss", "int", OpMask, []string{"1"}, vInt(6), false},
		{"int inrange", "int", OpInRange, []string{"1:5"}, vInt(5), true},
		{"int inrange out", "int", OpInRange, []string{"1:5"}, vInt(6), false},
		{"int notinrange", "int", OpNotInRange, []string{"1:5"}, vInt(6), true},
		{"int inmap", "int", OpInMap, []string{"1", "7"}, vInt(7), true},
		{"int inmap range", "int", OpInMap, []string{"10:20"}, vInt(15), true},
		{"int notinmap", "int", OpNotInMap, []string{"1", "7"}, vInt(7), false},
		{"s32 negative equal", "s32", OpEqual, []string{"-2"}, vInt(-2), true},
		{"s16 unsigned compare", "s16", OpGreaterThan, []string{"1"}, vInt(-1), true},
		{"u32 equal", "u32", OpEqual, []string{"3"}, vUint(3), true},
		{"u32 gt", "u32", OpGreaterThan, []string{"2"}, vUint(3), true},
		{"u32 lt", "u32", OpLessThan, []string{"2"}, vUint(3), false},
		{"u8 mask", "u8", OpMask, []string{"0x80"}, vUint(0x81), true},
		{"u64 equal big", "u64", OpEqual, []string{"1099511627776"}, vUint(big), true},
		{"u64 gt big", "u64", OpGreaterThan, []string{"5"}, vUint(big), true},
		{"u64 unsigned", "u64", OpGreaterThan, []string{"5"}, vUint(1 << 63), true},
		{"s64 signed", "s64", OpLessThan, []string{"0"}, vInt(-1), true},
		{"s64 equal", "s64", OpEqual, []string{"-1"}, vInt(-1), true},
		{"size_t equal", "size_t", OpEqual, []string{"4096"}, vUint(4096), true},
		{"size_t 32 bit", "size_t", OpEqual, []string{"1"}, vUint(big | 1), true},
		{"size_t gt", "size_t", OpGreaterThan, []string{"100"}, vUint(200), true},
		{"u64 not 32 bit", "u64", OpEqual, []string{"1"}, vUint(big | 1), false},
		{"unsigned long alias", "unsigned long", OpEqual, []string{"9"}, vUint(9), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := oneArg(t, tt.typ, af(0, tt.op, tt.vals...), tt.obs)
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStringOperators(t *testing.T) {
	tests := []struct {
		name string
		typ  string
		op   Operator
		vals []string
		obs  Value
		want bool
	}{
		{"string equal", "string", OpEqual, []string{"abc"}, vStr("abc"), true},
		{"string equal or", "string", OpEqual, []string{"x", "abc"}, vStr("abc"), true},
		{"string equal miss", "string", OpEqual, []string{"ab"}, vStr("abc"), false},
		{"string notequal", "string", OpNotEqual, []string{"x", "y"}, vStr("abc"), true},
		{"string notequal hit", "string", OpNotEqual, []string{"x", "abc"}, vStr("abc"), false},
		{"string prefix", "string", OpPrefix, []string{"/etc", "/boot"}, vStr("/boot/x"), true},
		{"string prefix miss", "string", OpPrefix, []string{"/etc"}, vStr("/home"), false},
		{"string notprefix", "string", OpNotPrefix, []string{"/etc"}, vStr("/home"), true},
		{"string postfix", "string", OpPostfix, []string{".so"}, vStr("libc.so"), true},
		{"string notpostfix", "string", OpNotPostfix, []string{".so"}, vStr("libc.a"), true},
		{"string substring", "string", OpSubString, []string{"bc"}, vStr("abcd"), true},
		{"string substring miss", "string", OpSubString, []string{"BC"}, vStr("abcd"), false},
		{"string substring ign", "string", OpSubStringIgnCase, []string{"BC"}, vStr("abcd"), true},
		{"empty string notprefix", "string", OpNotPrefix, []string{"/etc"}, vStr(""), true},
		{"empty string notpostfix", "string", OpNotPostfix, []string{"x"}, vStr(""), true},
		{"empty string prefix", "string", OpPrefix, []string{"/etc"}, vStr(""), false},
		{"filename alias", "filename", OpEqual, []string{"a"}, vStr("a"), true},
		{"char_buf equal", "char_buf", OpEqual, []string{"hello"}, vBytes("hello"), true},
		{"char_buf prefix", "char_buf", OpPrefix, []string{"he"}, vBytes("hello"), true},
		{"char_buf as text", "char_buf", OpEqual, []string{"hello"}, vStr("hello"), true},
		{"file equal", "file", OpEqual, []string{"/etc/passwd"}, vPath("/etc/passwd"), true},
		{"file prefix", "file", OpPrefix, []string{"/etc", "/boot"}, vPath("/etc/passwd"), true},
		{"file notprefix", "file", OpNotPrefix, []string{"/etc"}, vPath("/home/u"), true},
		{"file postfix", "file", OpPostfix, []string{"passwd"}, vPath("/etc/passwd"), true},
		{"path equal", "path", OpEqual, []string{"/a"}, vPath("/a"), true},
		{"fd prefix", "fd", OpPrefix, []string{"/a"}, vPath("/a/b"), true},
		{"file substring", "file", OpSubString, []string{"pass"}, vPath("/etc/passwd"), true},
		{"file filetype dir", "file", OpFileType, []string{"dir"}, Value{Kind: ValuePath, Str: "/a", Permission: "drwxr-xr-x"}, true},
		{"file notfiletype", "file", OpNotFileType, []string{"dir"}, Value{Kind: ValuePath, Str: "/a", Permission: "-rw-r--r--"}, true},
		{"file filetype no mode", "file", OpFileType, []string{"reg"}, vPath("/a"), false},
		{"sockaddr_un equal", "sockaddr_un", OpEqual, []string{"/run/x"}, vStr("/run/x"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := oneArg(t, tt.typ, af(0, tt.op, tt.vals...), tt.obs)
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSockOperators(t *testing.T) {
	tcp := Sock{Family: "AF_INET", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT", Saddr: "10.0.0.5", Daddr: "192.168.1.7", Sport: 40000, Dport: 443}
	tcp6 := Sock{Family: "AF_INET6", Protocol: "IPPROTO_TCP", Saddr: "fe80::1", Daddr: "2001:db8::2", Sport: 80, Dport: 22}
	unix := Sock{Family: "AF_UNIX", Saddr: "10.0.0.5", Daddr: "10.0.0.6"}

	tests := []struct {
		name string
		typ  string
		op   Operator
		vals []string
		obs  Sock
		want bool
	}{
		{"daddr cidr", "sock", OpDAddr, []string{"127.0.0.1/8", "192.168.0.0/16"}, tcp, true},
		{"daddr miss", "sock", OpDAddr, []string{"10.0.0.0/8"}, tcp, false},
		{"notdaddr", "sock", OpNotDAddr, []string{"10.0.0.0/8"}, tcp, true},
		{"notdaddr hit", "sock", OpNotDAddr, []string{"192.168.0.0/16"}, tcp, false},
		{"saddr single", "sock", OpSAddr, []string{"10.0.0.5"}, tcp, true},
		{"saddr v6", "sock", OpSAddr, []string{"fe80::/10"}, tcp6, true},
		{"saddr v4 against v6-only list", "sock", OpSAddr, []string{"fe80::/10"}, tcp, false},
		{"notsaddr v4 against v6-only list", "sock", OpNotSAddr, []string{"fe80::/10"}, tcp, true},
		{"addr on unix false", "sock", OpDAddr, []string{"10.0.0.0/8"}, unix, false},
		{"notaddr on unix false", "sock", OpNotDAddr, []string{"192.0.0.0/8"}, unix, false},
		{"dport", "sock", OpDPort, []string{"22", "443"}, tcp, true},
		{"dport range", "sock", OpDPort, []string{"400:500"}, tcp, true},
		{"dport miss", "sock", OpDPort, []string{"80"}, tcp, false},
		{"notdport", "sock", OpNotDPort, []string{"80"}, tcp, true},
		{"sport", "sock", OpSPort, []string{"40000"}, tcp, true},
		{"notsport", "sock", OpNotSPort, []string{"40000"}, tcp, false},
		{"sportpriv", "sock", OpSPortPriv, nil, tcp6, true},
		{"sportpriv no", "sock", OpSPortPriv, nil, tcp, false},
		{"notsportpriv", "sock", OpNotSPortPriv, nil, tcp, true},
		{"dportpriv", "sock", OpDPortPriv, nil, tcp6, true},
		{"protocol name", "sock", OpProtocol, []string{"IPPROTO_TCP"}, tcp, true},
		{"protocol number", "sock", OpProtocol, []string{"6"}, tcp, true},
		{"protocol miss", "sock", OpProtocol, []string{"IPPROTO_UDP"}, tcp, false},
		{"family name", "sock", OpFamily, []string{"AF_INET", "AF_INET6"}, tcp6, true},
		{"family miss", "sock", OpFamily, []string{"AF_INET"}, unix, false},
		{"state", "sock", OpState, []string{"TCP_SYN_SENT"}, tcp, true},
		{"state miss", "sock", OpState, []string{"TCP_LISTEN"}, tcp, false},
		{"socket type", "socket", OpDPort, []string{"443"}, tcp, true},
		{"skb type", "skb", OpDAddr, []string{"192.168.0.0/16"}, tcp, true},
		{"sockaddr saddr", "sockaddr", OpSAddr, []string{"10.0.0.0/8"}, tcp, true},
		{"sockaddr family", "sockaddr", OpFamily, []string{"AF_INET"}, tcp, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := oneArg(t, tt.typ, af(0, tt.op, tt.vals...), vSock(tt.obs))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v\n%s", got, tt.want, explainString(v))
			}
		})
	}
}

func TestCapabilityArgs(t *testing.T) {
	tests := []struct {
		name string
		op   Operator
		vals []string
		obs  Value
		want bool
	}{
		{"equal names", OpEqual, []string{"CAP_NET_RAW,CAP_SYS_ADMIN"}, vCaps("CAP_SYS_ADMIN", "CAP_NET_RAW"), true},
		{"equal mask number", OpEqual, []string{"0x2000"}, vCaps("CAP_NET_RAW"), true},
		{"mask", OpMask, []string{"CAP_SYS_ADMIN"}, vCaps("CAP_SYS_ADMIN", "CAP_KILL"), true},
		{"mask miss", OpMask, []string{"CAP_SYS_ADMIN"}, vCaps("CAP_KILL"), false},
		{"notequal", OpNotEqual, []string{"CAP_KILL"}, vCaps("CAP_SYS_ADMIN"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := oneArg(t, "cap_effective", af(0, tt.op, tt.vals...), tt.obs)
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCapabilitiesGained(t *testing.T) {
	h := kprobe("commit_creds", []Arg{arg(0, "cap_effective"), arg(1, "cap_effective")},
		&Selector{MatchArgs: []ArgFilter{{Args: []uint32{0, 1}, Operator: OpCapabilitiesGained}}})
	p := policyOf("p", h)

	for _, tt := range []struct {
		name     string
		old, new Value
		want     bool
	}{
		{"gained", vCaps("CAP_KILL"), vCaps("CAP_KILL", "CAP_SYS_ADMIN"), true},
		{"same", vCaps("CAP_KILL"), vCaps("CAP_KILL"), false},
		{"dropped", vCaps("CAP_KILL", "CAP_SYS_ADMIN"), vCaps("CAP_KILL"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := evaluate(t, p, kev("commit_creds", tt.old, tt.new))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSyscall64(t *testing.T) {
	p := policyOf("kill", tracepoint("raw_syscalls", "sys_enter",
		[]Arg{arg(4, "syscall64")},
		&Selector{MatchArgs: []ArgFilter{af(4, OpInMap, "list:dups")}}))
	p.Spec.Lists = []*List{{Name: "dups", Type: "syscalls", Values: []string{"sys_dup", "sys_dup2", "__ia32_sys_dup3"}}}

	tests := []struct {
		name string
		obs  Value
		want bool
	}{
		{"dup", vUint(32), true},
		{"dup2", vUint(33), true},
		{"write", vUint(1), false},
		{"dup3 on x64 is not the ia32 entry", vUint(292), false},
		{"dup3 on i386", vUint(330 | abiBit), true},
		{"raw json", Value{Kind: ValueOther, Raw: []byte(`{"id":32,"abi":"x64"}`)}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := evaluate(t, p, tev("raw_syscalls", "sys_enter", tt.obs))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v\n%s", got, tt.want, explainString(v))
			}
		})
	}

	v := evaluate(t, p, tev("raw_syscalls", "sys_enter", vUint(32)))
	if got := v.Selectors[0].Filters[0].Values; len(got) != 3 || got[0] != "sys_dup" {
		t.Errorf("list not expanded in trace: %v", got)
	}
}

func sysID(id uint64, abi string) Value {
	return Value{Kind: ValueUint, Type: "syscall_id", Uint: id, Str: abi}
}

// A name without ABI in a list is a system call of the default ABI of the
// host, so a call of a 32-bit ABI does not match it even when the number
// is the same call by name; the export of the id has no bit 31 and the
// numeric filters see it set.
func TestSyscall64ABI(t *testing.T) {
	listed := func(values ...string) *Policy {
		p := policyOf("kill", tracepoint("raw_syscalls", "sys_enter",
			[]Arg{arg(4, "syscall64")},
			&Selector{MatchArgs: []ArgFilter{af(4, OpInMap, "list:l")}}))
		p.Spec.Lists = []*List{{Name: "l", Type: "syscalls", Values: values}}

		return p
	}
	numeric := func(op Operator, values ...string) *Policy {
		return policyOf("kill", tracepoint("raw_syscalls", "sys_enter",
			[]Arg{arg(4, "syscall64")},
			&Selector{MatchArgs: []ArgFilter{af(4, op, values...)}}))
	}

	tests := []struct {
		name string
		pol  *Policy
		obs  Value
		want bool
	}{
		{"bare name, x64 call", listed("sys_dup", "sys_dup2"), sysID(33, "x64"), true},
		{"bare name, arm64 call", listed("sys_dup"), sysID(23, "arm64"), true},
		{"bare name, i386 call of the same name", listed("sys_dup", "sys_dup2"), sysID(63, "i386"), false},
		{"bare name, arm32 call of the same name", listed("sys_dup"), sysID(41, "arm32"), false},
		{"i386 entry, i386 call", listed("i386/sys_dup2"), sysID(63, "i386"), true},
		{"i386 entry, x64 call", listed("i386/sys_dup2"), sysID(33, "x64"), false},
		{"ia32 prefix, i386 call", listed("__ia32_sys_dup2"), sysID(63, "i386"), true},
		{"x64 entry, i386 call", listed("x64/sys_dup2"), sysID(63, "i386"), false},
		{"equal with bit 31, i386 call", numeric(OpEqual, "2147483711"), sysID(63, "i386"), true},
		{"equal without bit 31, i386 call", numeric(OpEqual, "63"), sysID(63, "i386"), false},
		{"equal, x64 call", numeric(OpEqual, "63"), sysID(63, "x64"), true},
		{"greater than 2^31, i386 call", numeric(OpGreaterThan, "2147483648"), sysID(63, "i386"), true},
		{"greater than 2^31, x64 call", numeric(OpGreaterThan, "2147483648"), sysID(63, "x64"), false},
		{"inmap number with bit 31, i386 call", numeric(OpInMap, "2147483711"), sysID(63, "i386"), true},
		{"inmap number without bit 31, i386 call", numeric(OpInMap, "63"), sysID(63, "i386"), false},
		{"bit 31 already in the id", numeric(OpEqual, "2147483711"), sysID(63|abiBit, "i386"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := evaluate(t, tt.pol, tev("raw_syscalls", "sys_enter", tt.obs))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v\n%s", got, tt.want, explainString(v))
			}
		})
	}
}

// The export names an untyped 64-bit argument by its field: long for a
// signed and ulong for an unsigned one.
func TestAutoTypedTracepointArgsByName(t *testing.T) {
	tests := []struct {
		name string
		op   Operator
		vals []string
		obs  Value
		want bool
	}{
		{"long equal", OpEqual, []string{"-5"}, Value{Kind: ValueInt, Type: "long", Int: -5}, true},
		{"long miss", OpEqual, []string{"5"}, Value{Kind: ValueInt, Type: "long", Int: -5}, false},
		{"long signed less", OpLessThan, []string{"0"}, Value{Kind: ValueInt, Type: "long", Int: -5}, true},
		{"ulong greater", OpGreaterThan, []string{"5"}, Value{Kind: ValueUint, Type: "ulong", Uint: 1 << 63}, true},
		{"ulong equal", OpEqual, []string{"9"}, Value{Kind: ValueUint, Type: "ulong", Uint: 9}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := policyOf("p", tracepoint("sched", "sched_process_exec",
				[]Arg{{Index: 0}}, &Selector{MatchArgs: []ArgFilter{af(0, tt.op, tt.vals...)}}))

			v := evaluate(t, p, tev("sched", "sched_process_exec", tt.obs))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v\n%s", got, tt.want, explainString(v))
			}
		})
	}
}

func TestAutoTypedTracepointArgs(t *testing.T) {
	p := policyOf("p", tracepoint("sched", "sched_process_exec",
		[]Arg{{Index: 0}}, &Selector{MatchArgs: []ArgFilter{af(0, OpEqual, "5")}}))

	if v := evaluate(t, p, tev("sched", "sched_process_exec", vInt(5))); v.Selector != 0 {
		t.Error("int arg should match")
	}

	if v := evaluate(t, p, tev("sched", "sched_process_exec", vUint(6))); v.Selector == 0 {
		t.Error("6 should not match")
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name string
		typ  string
		f    ArgFilter
		want string
	}{
		{"u32 negative", "u32", af(0, OpGreaterThan, "-1"), "-1"},
		{"int too big", "int", af(0, OpEqual, "4294967296"), "4294967296"},
		{"not a number", "int", af(0, OpEqual, "x"), `"x"`},
		{"inmap hex", "int", af(0, OpInMap, "0x10"), "0x10"},
		{"range without colon", "int", af(0, OpInRange, "5"), "min:max"},
		{"bad cidr", "sock", af(0, OpDAddr, "999.1.1.1/8"), "999.1.1.1/8"},
		{"bad family", "sock", af(0, OpFamily, "AF_NOPE"), "AF_NOPE"},
		{"prefix too long", "string", af(0, OpPrefix, strings.Repeat("a", 257)), "257"},
		{"postfix too long", "string", af(0, OpPostfix, strings.Repeat("a", 128)), "128"},
		{"empty postfix", "string", af(0, OpPostfix, ""), "empty"},
		{"unknown list", "syscall64", af(0, OpInMap, "list:nope"), "nope"},
		{"unknown capability", "cap_effective", af(0, OpEqual, "CAP_NOPE"), "CAP_NOPE"},
		{"string op on int", "int", af(0, OpPrefix, "a"), "Prefix"},
		{"missing arg", "int", af(9, OpEqual, "1"), "index 9"},
		{"addr on non-sock", "string", af(0, OpDAddr, "10.0.0.0/8"), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.f
			f.Pos = Pos{File: "p.yaml", Line: 12, Column: 3}
			p := policyOf("p", kprobe("fn", []Arg{arg(0, tt.typ)}, argSel(nil, f)))

			_, err := NewEvaluator(p)
			if err == nil {
				t.Fatal("want an error")
			}

			if !strings.Contains(err.Error(), "p.yaml:12:3") {
				t.Errorf("error does not name the position: %v", err)
			}

			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q lacks %q", err, tt.want)
			}
		})
	}
}

func explainString(v *Verdict) string {
	var sb strings.Builder

	_ = v.Explain(&sb)

	return sb.String()
}

// A substring filter that matches says which kernels it never matches on.
func TestSubStringNote(t *testing.T) {
	for op, want := range map[Operator]string{OpSubString: "6.17", OpSubStringIgnCase: "6.19"} {
		if v := oneArg(t, "string", af(0, op, "bc"), vStr("abcd")); v.Selector != 0 || !hasNote(v, want) {
			t.Errorf("%s: selector %d, notes %q, want one with %s", op, v.Selector, v.Notes, want)
		}

		if v := oneArg(t, "string", af(0, op, "x"), vStr("abcd")); v.Selector == 0 || hasNote(v, want) {
			t.Errorf("%s without a match: selector %d, notes %q", op, v.Selector, v.Notes)
		}
	}
}
