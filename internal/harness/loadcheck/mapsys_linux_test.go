//go:build linux

package loadcheck

import (
	"os"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// kmap is a kernel map opened by a map oracle test. Its methods issue one
// map syscall each and return the kernel's errno (0 on success), so a test
// can compare every answer with the pure-Go map of package ebpf/maps.
type kmap struct {
	fd        int
	keySize   uint32
	valueSize uint32
}

// needDisposableMaps skips a map oracle test unless eBPF is available and
// the kernel is a disposable one (bpf-loadcheck run sets
// LOADCHECK_DISPOSABLE_KERNEL=1 in its qemu guests).
func needDisposableMaps(t testing.TB) {
	t.Helper()
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("map oracle tests run only in a disposable kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 (bpf-loadcheck run does)")
	}
	if err := AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	raiseMemlock()
}

// newKmap creates a map. A kernel that does not know the type answers with
// EINVAL; the errno is returned so the caller can skip.
func newKmap(t testing.TB, spec MapSpec) (*kmap, syscall.Errno) {
	t.Helper()
	fd, errno := createMap(spec)
	if errno != 0 {
		return nil, errno
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return &kmap{fd: fd, keySize: spec.KeySize, valueSize: spec.ValueSize}, 0
}

func ptr(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

func (m *kmap) elem(cmd int, key, value []byte, flags uint64) syscall.Errno {
	attr := bpfMapElemAttr{MapFD: uint32(m.fd), Key: ptr(key), Value: ptr(value), Flags: flags}
	_, errno := bpfSyscall(cmd, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return errno
}

// lookup reads the value under key into a new buffer of size n (the value
// size, or ncpu*round8(value size) for per-CPU maps).
func (m *kmap) lookup(key []byte, n int) ([]byte, syscall.Errno) {
	v := make([]byte, n)
	if errno := m.elem(unix.BPF_MAP_LOOKUP_ELEM, key, v, 0); errno != 0 {
		return nil, errno
	}
	return v, 0
}

// update stores value under key with the BPF_ANY/NOEXIST/EXIST flags. Queue
// and stack maps take a nil key (push).
func (m *kmap) update(key, value []byte, flags uint64) syscall.Errno {
	return m.elem(unix.BPF_MAP_UPDATE_ELEM, key, value, flags)
}

// delete removes key.
func (m *kmap) delete(key []byte) syscall.Errno {
	return m.elem(unix.BPF_MAP_DELETE_ELEM, key, nil, 0)
}

// lookupAndDelete pops (queue, stack; key nil) or reads and removes key.
func (m *kmap) lookupAndDelete(key []byte, n int) ([]byte, syscall.Errno) {
	v := make([]byte, n)
	if errno := m.elem(unix.BPF_MAP_LOOKUP_AND_DELETE_ELEM, key, v, 0); errno != 0 {
		return nil, errno
	}
	return v, 0
}

// nextKey returns the key after key (nil: the first key).
func (m *kmap) nextKey(key []byte) ([]byte, syscall.Errno) {
	next := make([]byte, m.keySize)
	attr := bpfMapElemAttr{MapFD: uint32(m.fd), Key: ptr(key), Value: ptr(next)}
	_, errno := bpfSyscall(unix.BPF_MAP_GET_NEXT_KEY, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(key)
	runtime.KeepAlive(next)
	if errno != 0 {
		return nil, errno
	}
	return next, 0
}

// keys walks the map with nextKey from the start and returns every key in
// the kernel's order.
func (m *kmap) keys() ([][]byte, syscall.Errno) {
	var out [][]byte
	var k []byte
	for {
		next, errno := m.nextKey(k)
		if errno == unix.ENOENT {
			return out, 0
		}
		if errno != 0 {
			return out, errno
		}
		out = append(out, next)
		k = next
	}
}

// possibleCPUs is the number of possible CPUs, the per-CPU value count of
// the map syscalls (num_possible_cpus).
func possibleCPUs(t testing.TB) int {
	t.Helper()
	b, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		t.Fatalf("reading possible CPUs: %v", err)
	}
	n, err := parseCPUList(string(b))
	if err != nil {
		t.Fatalf("parsing possible CPUs %q: %v", b, err)
	}
	return n
}

// parseCPUList counts the CPUs of a kernel CPU list such as "0-3" or "0,2-5".
func parseCPUList(s string) (int, error) {
	n := 0
	start, cur, inRange := 0, 0, false
	flush := func() {
		if inRange {
			n += cur - start + 1
		} else {
			n++
		}
	}
	digits := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			cur = cur*10 + int(c-'0')
			digits = true
		case c == '-':
			start, cur, inRange = cur, 0, true
		case c == ',' || c == '\n':
			if digits {
				flush()
			}
			cur, inRange, digits = 0, false, false
		default:
			return 0, syscall.EINVAL
		}
	}
	if digits {
		flush()
	}
	return n, nil
}

func TestParseCPUList(t *testing.T) {
	for in, want := range map[string]int{"0\n": 1, "0-3\n": 4, "0,2-5": 5, "0-1,4,6-7\n": 5} {
		if got, err := parseCPUList(in); err != nil || got != want {
			t.Errorf("parseCPUList(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
}

// TestKmapHash exercises the map syscall wrappers on a hash map, the shape
// the map oracle tests follow: one kernel call, one expected errno.
func TestKmapHash(t *testing.T) {
	needDisposableMaps(t)
	m, errno := newKmap(t, MapSpec{Type: 1 /* hash */, KeySize: 4, ValueSize: 8, MaxEntries: 2})
	if errno != 0 {
		t.Fatalf("creating hash map: %v", errno)
	}
	k := func(i byte) []byte { return []byte{i, 0, 0, 0} }
	v := make([]byte, 8)
	steps := []struct {
		name string
		got  syscall.Errno
		want syscall.Errno
	}{
		{"insert 1", m.update(k(1), v, 0), 0},
		{"noexist 1", m.update(k(1), v, 1), unix.EEXIST},
		{"exist 2", m.update(k(2), v, 2), unix.ENOENT},
		{"insert 2", m.update(k(2), v, 0), 0},
		{"insert 3 full", m.update(k(3), v, 0), unix.E2BIG},
		{"delete 3", m.delete(k(3)), unix.ENOENT},
	}
	for _, s := range steps {
		if s.got != s.want {
			t.Errorf("%s: errno %v, want %v", s.name, s.got, s.want)
		}
	}
	if _, errno := m.lookup(k(1), 8); errno != 0 {
		t.Errorf("lookup 1: %v", errno)
	}
	if _, errno := m.lookupAndDelete(k(1), 8); errno != 0 && errno != unix.EINVAL && errno != syscall.Errno(524) /* ENOTSUPP */ {
		t.Errorf("lookup_and_delete 1: %v", errno) // hash maps gained it in 5.14
	}
	if keys, errno := m.keys(); errno != 0 || len(keys) == 0 {
		t.Errorf("keys = %d, %v", len(keys), errno)
	}
	_ = possibleCPUs(t)
}
