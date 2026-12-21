//go:build linux

package loadcheck

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleCgroupDevice attaches a cgroup device program to a cgroup that
// the test process joins and makes the accesses that the hook decides on:
// opening /dev/null and /dev/zero for reading, writing and both, and mknod of
// a character and a block device. The program records the loads of the
// context (the word and its narrow parts, major and minor) and denies the
// device 1:5 (zero). For each access the test compares three things: the
// context the kernel built against what the call implies, the record of the
// kernel against the interpreter's run on the context the kernel recorded,
// and the errno of the call against ctx.CgroupVerdict of the interpreter's
// return value.
func TestOracleCgroupDevice(t *testing.T) {
	k := needCgroupHook(t, "cgroup_device")
	cg := newSockCgroup(t)
	l, ok := ctx.Lookup(progs.TypeCgroupDevice, progs.AttachCgroupDevice)
	if !ok {
		t.Fatal("no layout for cgroup_device")
	}
	const denyMajor, denyMinor = 1, 5
	ld := loadCgroupProg(t, cgDeviceProgram(l, k, denyMajor, denyMinor), "cgdev", progs.TypeCgroupDevice, progs.AttachCgroupDevice)
	cg.attach(t, ld.prog, progs.AttachCgroupDevice)

	dir := t.TempDir()
	open := func(path string, flags int) func() error {
		return func() error {
			fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0)
			if err == nil {
				_ = unix.Close(fd)
			}
			return err
		}
	}
	mknod := func(name string, mode uint32, major, minor uint32) func() error {
		return func() error {
			p := filepath.Join(dir, name)
			err := unix.Mknod(p, mode|0o600, int(unix.Mkdev(major, minor)))
			if err == nil {
				_ = os.Remove(p)
			}
			return err
		}
	}
	const (
		rd = ctx.DevcgAccRead
		wr = ctx.DevcgAccWrite
		mk = ctx.DevcgAccMknod
	)
	for _, tc := range []struct {
		name         string
		do           func() error
		access, kind uint32
		major, minor uint32
	}{
		{"open null O_RDONLY", open("/dev/null", unix.O_RDONLY), rd, ctx.DevcgDevChar, 1, 3},
		{"open null O_WRONLY", open("/dev/null", unix.O_WRONLY), wr, ctx.DevcgDevChar, 1, 3},
		{"open null O_RDWR", open("/dev/null", unix.O_RDWR), rd | wr, ctx.DevcgDevChar, 1, 3},
		{"open zero O_RDONLY", open("/dev/zero", unix.O_RDONLY), rd, ctx.DevcgDevChar, 1, 5},
		{"open zero O_RDWR", open("/dev/zero", unix.O_RDWR), rd | wr, ctx.DevcgDevChar, 1, 5},
		{"mknod char 1:3", mknod("null", unix.S_IFCHR, 1, 3), mk, ctx.DevcgDevChar, 1, 3},
		{"mknod char 1:5", mknod("zero", unix.S_IFCHR, 1, 5), mk, ctx.DevcgDevChar, 1, 5},
		{"mknod block 7:0", mknod("loop0", unix.S_IFBLK, 7, 0), mk, ctx.DevcgDevBlock, 7, 0},
		{"mknod block 1:5", mknod("blk15", unix.S_IFBLK, 1, 5), mk, ctx.DevcgDevBlock, 1, 5},
		{"mknod char 259:70000", mknod("big", unix.S_IFCHR, 259, 70000), mk, ctx.DevcgDevChar, 259, 70000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ld.clear(t)
			err := tc.do()
			rec := ld.value(t)

			// What the kernel built, against what the call implies.
			want := tc.access<<16 | tc.kind
			got := map[string]int64{}
			for _, name := range []string{"load4@0", "load4@4", "load4@8"} {
				v, _ := ld.slotValue(rec, name)
				got[name] = v
			}
			if uint32(got["load4@0"]) != want || uint32(got["load4@4"]) != tc.major || uint32(got["load4@8"]) != tc.minor {
				if got["load4@0"] == 0 && got["load4@4"] == 0 && got["load4@8"] == 0 {
					t.Fatalf("the program did not run (the call: %s)", describe(err))
				}
				t.Errorf("context = access_type %#x major %d minor %d, the call implies %#x %d %d",
					got["load4@0"], got["load4@4"], got["load4@8"], want, tc.major, tc.minor)
			}

			// The interpreter, on the context the kernel recorded.
			c := &ctx.CgroupDevice{AccessType: uint32(got["load4@0"]), Major: uint32(got["load4@4"]), Minor: uint32(got["load4@8"])}
			model, ret, merr := ld.model(c, nil)
			if merr != nil {
				t.Fatalf("interpreter: %v", merr)
			}
			ld.compare(t, "record", rec, model)

			// The verdict.
			verdict, _ := ctx.CgroupVerdict(ret, 0)
			switch {
			case verdict == 0 && err != nil:
				t.Errorf("the interpreter allows, the call failed: %v", err)
			case verdict != 0 && !errors.Is(err, syscall.Errno(-verdict)):
				t.Errorf("the interpreter denies with %d, the call: %s", verdict, describe(err))
			}
		})
	}
}
