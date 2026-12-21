package loadcheck

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf/kernel"
)

// The start of the format file of raw_syscalls/sys_enter on Linux 6.12 and
// what an EL9 kernel has more.
const (
	mainlineFormat = `name: sys_enter
ID: 393
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:long id;	offset:8;	size:8;	signed:1;
	field:unsigned long args[6];	offset:16;	size:48;	signed:0;

print fmt: "NR %ld", REC->id
`

	pidField  = "	field:int common_pid;	offset:4;	size:4;	signed:1;\n"
	lazyField = "	field:unsigned char common_preempt_lazy_count;	offset:8;	size:1;	signed:0;\n"
)

func TestClassifyTracepointFields(t *testing.T) {
	for _, c := range []struct {
		name, format string
		want         kernel.State
	}{
		{"mainline", mainlineFormat, kernel.Present},
		{"lazy count", strings.Replace(mainlineFormat, pidField, pidField+lazyField, 1), kernel.Absent},
		{"another common field", strings.Replace(mainlineFormat, pidField, pidField+"	field:int common_new;	offset:8;	size:4;	signed:1;\n", 1), kernel.Unknown},
		{"a common field less", strings.Replace(mainlineFormat, pidField, "", 1), kernel.Unknown},
		{"empty", "", kernel.Unknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, why := classifyTracepointFields(c.format); got != c.want {
				t.Errorf("%v (%s), want %v", got, why, c.want)
			}
		})
	}
}

func TestClassifyLSMList(t *testing.T) {
	for _, c := range []struct {
		list string
		want kernel.State
	}{
		{"lockdown,capability,landlock,yama,selinux,bpf", kernel.Present},
		{"bpf\n", kernel.Present},
		{"lockdown,capability,landlock,yama,apparmor\n", kernel.Absent},
		{"capability,bpfilter", kernel.Absent},
		{"", kernel.Unknown},
	} {
		if got, why := classifyLSMList(c.list); got != c.want {
			t.Errorf("%q: %v (%s), want %v", c.list, got, why, c.want)
		}
	}
}
