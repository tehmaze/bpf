package object

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestParseSection(t *testing.T) {
	type want struct {
		typ       progs.Type
		attach    progs.AttachType
		attachTo  string
		sleepable bool
	}
	tests := map[string]want{
		"socket":     {typ: progs.TypeSocketFilter},
		"sk_lookup":  {typ: progs.TypeSKLookup, attach: progs.AttachSKLookup},
		"netfilter":  {typ: progs.TypeNetfilter, attach: progs.AttachNetfilter},
		"perf_event": {typ: progs.TypePerfEvent},
		"syscall":    {typ: progs.TypeSyscall, sleepable: true},

		"xdp":              {typ: progs.TypeXDP, attach: progs.AttachXDP},
		"xdp.frags":        {typ: progs.TypeXDP, attach: progs.AttachXDP},
		"xdp/devmap":       {typ: progs.TypeXDP, attach: progs.AttachXDPDevMap},
		"xdp/cpumap":       {typ: progs.TypeXDP, attach: progs.AttachXDPCPUMap},
		"xdp.frags/devmap": {typ: progs.TypeXDP, attach: progs.AttachXDPDevMap},
		"xdp.frags/cpumap": {typ: progs.TypeXDP, attach: progs.AttachXDPCPUMap},

		"tc":          {typ: progs.TypeSchedCLS},
		"classifier":  {typ: progs.TypeSchedCLS},
		"action":      {typ: progs.TypeSchedACT},
		"tcx/ingress": {typ: progs.TypeSchedCLS, attach: progs.AttachTcxIngress},
		"tcx/egress":  {typ: progs.TypeSchedCLS, attach: progs.AttachTcxEgress},
		"tc/ingress":  {typ: progs.TypeSchedCLS, attach: progs.AttachTcxIngress},
		"tc/egress":   {typ: progs.TypeSchedCLS, attach: progs.AttachTcxEgress},

		"kprobe/sys_execve":             {typ: progs.TypeKprobe, attachTo: "sys_execve"},
		"kprobe":                        {typ: progs.TypeKprobe},
		"kretprobe/sys_execve":          {typ: progs.TypeKprobe, attachTo: "sys_execve"},
		"ksyscall/execve":               {typ: progs.TypeKprobe, attachTo: "execve"},
		"kretsyscall/execve":            {typ: progs.TypeKprobe, attachTo: "execve"},
		"kprobe.multi/vfs_*":            {typ: progs.TypeKprobe, attach: progs.AttachTraceKprobeMulti, attachTo: "vfs_*"},
		"kretprobe.multi/vfs_*":         {typ: progs.TypeKprobe, attach: progs.AttachTraceKprobeMulti, attachTo: "vfs_*"},
		"uprobe//bin/sh:readline":       {typ: progs.TypeKprobe, attachTo: "/bin/sh:readline"},
		"uprobe.s//bin/sh:readline":     {typ: progs.TypeKprobe, attachTo: "/bin/sh:readline", sleepable: true},
		"uretprobe.s//bin/sh:readline":  {typ: progs.TypeKprobe, attachTo: "/bin/sh:readline", sleepable: true},
		"uprobe.multi//bin/sh:read*":    {typ: progs.TypeKprobe, attach: progs.AttachTraceUprobeMulti, attachTo: "/bin/sh:read*"},
		"uretprobe.multi//bin/sh:read*": {typ: progs.TypeKprobe, attach: progs.AttachTraceUprobeMulti, attachTo: "/bin/sh:read*"},
		"tracepoint/syscalls/sys_enter": {typ: progs.TypeTracepoint, attachTo: "syscalls/sys_enter"},
		"tp/sched/sched_switch":         {typ: progs.TypeTracepoint, attachTo: "sched/sched_switch"},
		"raw_tracepoint/sys_enter":      {typ: progs.TypeRawTracepoint, attachTo: "sys_enter"},
		"raw_tp/sys_enter":              {typ: progs.TypeRawTracepoint, attachTo: "sys_enter"},
		"raw_tp.w/bpf_testmod_test_wr":  {typ: progs.TypeRawTracepointWritable, attachTo: "bpf_testmod_test_wr"},
		"raw_tracepoint.w/x":            {typ: progs.TypeRawTracepointWritable, attachTo: "x"},
		"tp_btf/sched_switch":           {typ: progs.TypeTracing, attach: progs.AttachTraceRawTP, attachTo: "sched_switch"},
		"fentry/do_unlinkat":            {typ: progs.TypeTracing, attach: progs.AttachTraceFentry, attachTo: "do_unlinkat"},
		"fexit/do_unlinkat":             {typ: progs.TypeTracing, attach: progs.AttachTraceFexit, attachTo: "do_unlinkat"},
		"fmod_ret/security_file_open":   {typ: progs.TypeTracing, attach: progs.AttachModifyReturn, attachTo: "security_file_open"},
		"fentry.s/do_unlinkat":          {typ: progs.TypeTracing, attach: progs.AttachTraceFentry, attachTo: "do_unlinkat", sleepable: true},
		"fexit.s/do_unlinkat":           {typ: progs.TypeTracing, attach: progs.AttachTraceFexit, attachTo: "do_unlinkat", sleepable: true},
		"fmod_ret.s/security_file_open": {typ: progs.TypeTracing, attach: progs.AttachModifyReturn, attachTo: "security_file_open", sleepable: true},
		"lsm/file_open":                 {typ: progs.TypeLSM, attach: progs.AttachLSMMAC, attachTo: "file_open"},
		"lsm.s/file_open":               {typ: progs.TypeLSM, attach: progs.AttachLSMMAC, attachTo: "file_open", sleepable: true},
		"lsm_cgroup/socket_bind":        {typ: progs.TypeLSM, attach: progs.AttachLSMCgroup, attachTo: "socket_bind"},
		"iter/task":                     {typ: progs.TypeTracing, attach: progs.AttachTraceIter, attachTo: "task"},
		"iter.s/task":                   {typ: progs.TypeTracing, attach: progs.AttachTraceIter, attachTo: "task", sleepable: true},
		"freplace/xdp_prog":             {typ: progs.TypeExt, attachTo: "xdp_prog"},
		"struct_ops/tcp_ops":            {typ: progs.TypeStructOps, attachTo: "tcp_ops"},
		"struct_ops.s/tcp_ops":          {typ: progs.TypeStructOps, attachTo: "tcp_ops", sleepable: true},
		"cgroup_skb/ingress":            {typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetIngress},
		"cgroup_skb/egress":             {typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetEgress},
		"cgroup/skb":                    {typ: progs.TypeCgroupSKB},
		"cgroup/sock":                   {typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate},
		"cgroup/sock_create":            {typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate},
		"cgroup/sock_release":           {typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockRelease},
		"cgroup/post_bind4":             {typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInet4PostBind},
		"cgroup/post_bind6":             {typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInet6PostBind},
		"cgroup/dev":                    {typ: progs.TypeCgroupDevice, attach: progs.AttachCgroupDevice},
		"cgroup/bind4":                  {typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Bind},
		"cgroup/connect6":               {typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Connect},
		"cgroup/sendmsg4":               {typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP4Sendmsg},
		"cgroup/recvmsg6":               {typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP6Recvmsg},
		"cgroup/getpeername4":           {typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Getpeername},
		"cgroup/getsockname_unix":       {typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUnixGetsockname},
		"cgroup/sysctl":                 {typ: progs.TypeCgroupSysctl, attach: progs.AttachCgroupSysctl},
		"cgroup/getsockopt":             {typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupGetsockopt},
		"cgroup/setsockopt":             {typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupSetsockopt},
		"sockops":                       {typ: progs.TypeSockOps, attach: progs.AttachCgroupSockOps},
		"sk_skb/stream_parser":          {typ: progs.TypeSKSKB, attach: progs.AttachSKSKBStreamParser},
		"sk_skb/stream_verdict":         {typ: progs.TypeSKSKB, attach: progs.AttachSKSKBStreamVerdict},
		"sk_skb":                        {typ: progs.TypeSKSKB},
		"sk_msg":                        {typ: progs.TypeSKMsg, attach: progs.AttachSKMsgVerdict},
		"flow_dissector":                {typ: progs.TypeFlowDissector, attach: progs.AttachFlowDissector},
		"lwt_in":                        {typ: progs.TypeLWTIn},
		"lwt_out":                       {typ: progs.TypeLWTOut},
		"lwt_xmit":                      {typ: progs.TypeLWTXmit},
		"lwt_seg6local":                 {typ: progs.TypeLWTSeg6Local},
		"sk_reuseport":                  {typ: progs.TypeSKReuseport, attach: progs.AttachSKReuseportSelect},
		"sk_reuseport/migrate":          {typ: progs.TypeSKReuseport, attach: progs.AttachSKReuseportSelectOrMigrate},
	}
	for sec, w := range tests {
		got, ok := parseSection(sec)
		if !ok {
			t.Errorf("%q: not known", sec)
			continue
		}
		if got != sectionInfo(w) {
			t.Errorf("%q: %+v, want %+v", sec, got, w)
		}
	}
	for _, sec := range []string{"", "prog", ".text", "tcp", "kprobes/x", "xdpx", "socketx", "tracepoints/x", "xdp/other", "socket/x"} {
		if got, ok := parseSection(sec); ok {
			t.Errorf("%q: unexpectedly known as %+v", sec, got)
		}
	}
}

// testSection is a section of a synthetic ELF.
type testSection struct {
	name  string
	flags uint64
	data  []byte
}

const (
	shfAlloc     = 2
	shfExecInstr = 4
	machineBPF   = 247
)

// buildELF writes an ELF64 relocatable object with the given sections and no
// symbols.
func buildELF(order binary.ByteOrder, machine uint16, secs []testSection) []byte {
	b := make([]byte, 64)
	copy(b, "\x7fELF")
	b[4], b[6] = 2, 1 // ELFCLASS64, EV_CURRENT
	b[5] = 1          // little endian
	if order == binary.BigEndian {
		b[5] = 2
	}
	type shdr struct {
		name, typ        uint32
		flags, off, size uint64
	}
	pad := func() {
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
	}
	strtab := []byte{0}
	hdrs := []shdr{{}} // the null section
	for _, s := range secs {
		hdrs = append(hdrs, shdr{name: uint32(len(strtab)), typ: 1, flags: s.flags, off: uint64(len(b)), size: uint64(len(s.data))})
		strtab = append(append(strtab, s.name...), 0)
		b = append(b, s.data...)
		pad()
	}
	h := shdr{name: uint32(len(strtab)), typ: 3, off: uint64(len(b))}
	strtab = append(append(strtab, ".shstrtab"...), 0)
	h.size = uint64(len(strtab))
	b = append(b, strtab...)
	pad()
	hdrs = append(hdrs, h)
	shoff := len(b)
	for _, h := range hdrs {
		e := make([]byte, 64)
		order.PutUint32(e[0:], h.name)
		order.PutUint32(e[4:], h.typ)
		order.PutUint64(e[8:], h.flags)
		order.PutUint64(e[24:], h.off)
		order.PutUint64(e[32:], h.size)
		order.PutUint64(e[48:], 1)
		b = append(b, e...)
	}
	order.PutUint16(b[16:], 1) // ET_REL
	order.PutUint16(b[18:], machine)
	order.PutUint32(b[20:], 1)
	order.PutUint64(b[40:], uint64(shoff))
	order.PutUint16(b[52:], 64)
	order.PutUint16(b[58:], 64)
	order.PutUint16(b[60:], uint16(len(hdrs)))
	order.PutUint16(b[62:], uint16(len(hdrs)-1))
	return b
}

// returnZero is the program "r0 = 0; exit".
var returnZero = []byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}

func TestLoadSectionNames(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		secs := []testSection{
			{name: "license", flags: shfAlloc, data: []byte("Dual MIT/GPL\x00")},
			{name: "version", flags: shfAlloc, data: order.(binary.AppendByteOrder).AppendUint32(nil, 0x060102)},
		}
		for _, name := range []string{"xdp", "kprobe/sys_execve", "uprobe.s//bin/sh:f", "tracepoint/syscalls/sys_enter_openat", "cgroup/bind4", "?tc", "oddly_named"} {
			secs = append(secs, testSection{name: name, flags: shfAlloc | shfExecInstr, data: returnZero})
		}
		c, err := Load(bytes.NewReader(buildELF(order, machineBPF, secs)))
		if err != nil {
			t.Fatalf("%v: %v", order, err)
		}
		if c.License != "Dual MIT/GPL" || c.KernelVersion != 0x060102 || c.ByteOrder != order || c.BTF != nil {
			t.Errorf("%v: license %q, version %#x, BTF %v", order, c.License, c.KernelVersion, c.BTF)
		}
		if len(c.Programs) != 7 {
			t.Fatalf("%v: %d programs, want 7", order, len(c.Programs))
		}
		for _, p := range c.Programs {
			// A leading "?" only stops libbpf from loading the program.
			info, known := parseSection(strings.TrimPrefix(p.Section, "?"))
			if p.NoAutoload != strings.HasPrefix(p.Section, "?") {
				t.Errorf("%v: %s: NoAutoload %v", order, p.Name, p.NoAutoload)
			}
			if p.Name != p.Section || p.Type != info.typ || p.AttachType != info.attach || p.AttachTo != info.attachTo || p.Sleepable != info.sleepable {
				t.Errorf("%v: %+v does not follow its section", order, p)
			}
			if known != (p.Err == nil) || (!known && !errors.Is(p.Err, ErrUnknownSection)) {
				t.Errorf("%v: %s: err %v, known %v", order, p.Name, p.Err, known)
			}
			// Even a program in an unknown section is linked.
			if len(p.Instructions) != 2 || len(p.Raw) != 2 {
				t.Errorf("%v: %s: %d instructions", order, p.Name, len(p.Instructions))
			}
		}
		if p := c.Program("?tc"); p == nil || p.Type != progs.TypeSchedCLS || p.Err != nil {
			t.Errorf("?tc: %+v", p)
		}
		if p := c.Program("oddly_named"); p == nil || p.Type != progs.TypeUnspec {
			t.Errorf("oddly_named: %+v", p)
		}
		vm, err := c.NewVM("xdp")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := vm.Run(make([]byte, 8)); err != nil || got != 0 {
			t.Errorf("xdp: %d, %v", got, err)
		}
		if _, err := c.NewVM("oddly_named"); err != nil {
			t.Errorf("a program in an unknown section still runs: %v", err)
		}
	}
}
