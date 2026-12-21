package ctx

import (
	"bytes"
	"errors"
	"testing"
)

func TestMemoryMapOverlap(t *testing.T) {
	var m Memory
	if err := m.Map(0x1000, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		addr uint64
		n    int
		ok   bool
	}{
		{"adjacent after", 0x1010, 4, true},
		{"adjacent before", 0xff0, 16, true},
		{"overlap head", 0xff8, 16, false},
		{"overlap tail", 0x100f, 4, false},
		{"inside", 0x1004, 2, false},
		{"covering", 0x800, 0x1000, false},
		{"wraps", ^uint64(0) - 2, 8, false},
		{"empty", 0x1004, 0, true},
		{"at top", ^uint64(0) - 3, 4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := m.Map(tc.addr, make([]byte, tc.n))
			if (err == nil) != tc.ok {
				t.Fatalf("Map(%#x, %d) = %v, want ok=%v", tc.addr, tc.n, err, tc.ok)
			}
		})
	}
}

func TestMemoryRead(t *testing.T) {
	var m Memory
	// Map out of order to exercise the sorted insert.
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(m.Map(0x2000, []byte("EFGH")))
	must(m.Map(0x1000, []byte("ABCD")))
	must(m.Map(0x1004, []byte("1234")))
	must(m.Map(0x3000, []byte("xy")))
	for _, tc := range []struct {
		name string
		addr uint64
		n    int
		want string
		ok   bool
	}{
		{"whole", 0x1000, 4, "ABCD", true},
		{"span contiguous", 0x1002, 4, "CD12", true},
		{"span to end", 0x1000, 8, "ABCD1234", true},
		{"past contiguous", 0x1006, 4, "", false},
		{"gap", 0x2002, 4, "", false},
		{"unmapped", 0x1800, 1, "", false},
		{"zero length anywhere", 0x1800, 0, "", true},
		{"before all", 0, 1, "", false},
		{"wrap", ^uint64(0), 2, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := bytes.Repeat([]byte{'.'}, tc.n)
			err := m.Read(dst, tc.addr)
			if tc.ok {
				if err != nil || string(dst) != tc.want {
					t.Fatalf("Read = %q, %v; want %q", dst, err, tc.want)
				}
				return
			}
			if !errors.Is(err, ErrFault) {
				t.Fatalf("err = %v, want ErrFault", err)
			}
			if !bytes.Equal(dst, bytes.Repeat([]byte{'.'}, tc.n)) {
				t.Fatalf("dst changed on fault: %q", dst)
			}
		})
	}
}

func TestMemoryReadString(t *testing.T) {
	var m Memory
	_ = m.Map(0x1000, []byte("hel"))
	_ = m.Map(0x1003, []byte("lo\x00junk"))
	_ = m.Map(0x2000, []byte("tail")) // no NUL, then unmapped
	for _, tc := range []struct {
		name string
		addr uint64
		room int
		want string
		n    int
		err  bool
	}{
		{"spans segments", 0x1000, 16, "hello", 6, false},
		{"truncated", 0x1000, 4, "hel", 4, false},
		{"exact fit", 0x1000, 6, "hello", 6, false},
		{"one byte", 0x1000, 1, "", 1, false},
		{"empty dst", 0x1000, 0, "", 0, false},
		{"empty string", 0x1005, 8, "", 1, false},
		{"cut at unmapped", 0x2000, 16, "tail", 5, false},
		{"unmapped", 0x3000, 8, "", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := make([]byte, tc.room)
			n, err := m.ReadString(dst, tc.addr)
			if tc.err {
				if !errors.Is(err, ErrFault) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil || n != tc.n {
				t.Fatalf("n, err = %d, %v; want %d", n, err, tc.n)
			}
			if tc.n > 0 && (string(dst[:n-1]) != tc.want || dst[n-1] != 0) {
				t.Fatalf("dst = %q, want %q and NUL", dst[:n], tc.want)
			}
		})
	}
}

func TestMemoryNil(t *testing.T) {
	var m *Memory
	if err := m.Read(make([]byte, 1), 0); !errors.Is(err, ErrFault) {
		t.Fatalf("nil Memory Read = %v", err)
	}
	if _, err := m.ReadString(make([]byte, 4), 0); !errors.Is(err, ErrFault) {
		t.Fatalf("nil Memory ReadString = %v", err)
	}
}

func FuzzMemoryRead(f *testing.F) {
	f.Add(uint64(0x1000), uint16(4), uint64(0x1002), uint16(8))
	f.Add(^uint64(0), uint16(1), ^uint64(0), uint16(3))
	f.Fuzz(func(t *testing.T, a1 uint64, n1 uint16, addr uint64, n uint16) {
		var m Memory
		src := make([]byte, n1)
		for i := range src {
			src[i] = byte(i + 1)
		}
		mapped := m.Map(a1, src) == nil
		dst := make([]byte, n)
		err := m.Read(dst, addr)
		ok := mapped && n1 > 0 && addr >= a1 && uint64(n) <= uint64(n1) && addr-a1 <= uint64(n1)-uint64(n)
		if n == 0 {
			ok = true
		}
		if ok != (err == nil) {
			t.Fatalf("Read(%#x, %d) over [%#x, +%d) = %v, want ok=%v", addr, n, a1, n1, err, ok)
		}
		if err == nil && n > 0 && !bytes.Equal(dst, src[addr-a1:][:n]) {
			t.Fatalf("Read returned %v", dst)
		}
		s := make([]byte, 8)
		if k, err := m.ReadString(s, addr); err == nil && (k < 1 || k > len(s) || s[k-1] != 0) {
			t.Fatalf("ReadString = %d, %v", k, s)
		}
	})
}

func TestMemoryWrite(t *testing.T) {
	a, b, c := make([]byte, 4), make([]byte, 4), make([]byte, 4)
	var m Memory
	for addr, seg := range map[uint64][]byte{0x1000: a, 0x1004: b, 0x2000: c} {
		if err := m.Map(addr, seg); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Write(0x1002, []byte("wxyz")); err != nil {
		t.Fatal(err)
	}
	if string(a) != "\x00\x00wx" || string(b) != "yz\x00\x00" {
		t.Errorf("across touching segments: %q %q", a, b)
	}
	for name, tc := range map[string]struct {
		addr uint64
		n    int
	}{
		"gap":       {0x1006, 4},
		"unmapped":  {0x3000, 1},
		"wraps":     {^uint64(0), 2},
		"into gap":  {0x2002, 4},
		"before":    {0xfff, 2},
		"past all":  {0x2004, 1},
		"long tail": {0x1000, 12},
	} {
		before := string(a) + string(b) + string(c)
		if err := m.Write(tc.addr, make([]byte, tc.n)); !errors.Is(err, ErrFault) {
			t.Errorf("%s: %v, want ErrFault", name, err)
		}
		if after := string(a) + string(b) + string(c); after != before {
			t.Errorf("%s: partial write: %q -> %q", name, before, after)
		}
	}
	if err := m.Write(0x9999, nil); err != nil {
		t.Errorf("empty write: %v", err)
	}
	var nilMem *Memory
	if err := nilMem.Write(0, []byte{1}); !errors.Is(err, ErrFault) {
		t.Errorf("nil memory: %v", err)
	}
}

// TestMemoryMapAliases pins that Map keeps the caller's slice: writes through
// it are seen by Read and ReadString, and Write is seen through the slice. A
// slice that is reallocated by append is another array and is not seen.
func TestMemoryMapAliases(t *testing.T) {
	var m Memory
	b := make([]byte, 8, 16)
	if err := m.Map(0x1000, b); err != nil {
		t.Fatal(err)
	}

	copy(b, "abc")
	got := make([]byte, 3)
	if err := m.Read(got, 0x1000); err != nil || string(got) != "abc" {
		t.Fatalf("Read after a write through the slice = %q, %v", got, err)
	}
	str := make([]byte, 8)
	if n, err := m.ReadString(str, 0x1000); err != nil || n != 4 || string(str[:3]) != "abc" {
		t.Fatalf("ReadString = %d, %q, %v", n, str, err)
	}

	if err := m.Write(0x1004, []byte("xy")); err != nil || string(b[4:6]) != "xy" {
		t.Fatalf("Write is not visible through the slice: %q, %v", b, err)
	}

	// Growing within capacity writes into the same array but the mapping
	// keeps its length: the new bytes are not mapped.
	b = append(b, 'z')
	if err := m.Read(make([]byte, 1), 0x1008); err == nil {
		t.Error("append within capacity grew the mapping")
	}

	// Growing past the capacity moves the slice: writes to the new array
	// do not reach the mapping.
	b = append(b[:cap(b)], 'q')
	b[0] = 'Z'
	if err := m.Read(got[:1], 0x1000); err != nil || got[0] != 'a' {
		t.Errorf("a reallocated slice is still seen: %q, %v", got[:1], err)
	}
}
