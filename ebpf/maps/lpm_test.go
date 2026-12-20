package maps

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func key4(s string) []byte {
	p := netip.MustParsePrefix(s)
	a := p.Addr().As4()
	return LPMKey(uint32(p.Bits()), a[:])
}

func key6(s string) []byte {
	p := netip.MustParsePrefix(s)
	a := p.Addr().As16()
	return LPMKey(uint32(p.Bits()), a[:])
}

func TestLPMLookup(t *testing.T) {
	m := NewLPMTrie(8, 4, 10)
	for i, p := range []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "0.0.0.0/0", "192.168.0.0/16"} {
		if err := m.Update(key4(p), v(byte(i+1)), UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		key  string
		want byte
	}{
		{"10.1.2.3/32", 3}, {"10.1.3.3/32", 2}, {"10.9.9.9/32", 1}, {"11.0.0.0/32", 4},
		{"192.168.5.5/32", 5}, {"10.1.2.3/16", 2}, {"10.1.2.3/8", 1}, {"10.1.2.3/0", 4},
	}
	for _, tt := range tests {
		got := m.Lookup(key4(tt.key))
		if got == nil || got[0] != tt.want {
			t.Errorf("lookup %s = %v, want %d", tt.key, got, tt.want)
		}
	}
	// A prefix length above the data bits finds nothing.
	if got := m.Lookup(LPMKey(99, []byte{10, 1, 2, 3})); got != nil {
		t.Errorf("lookup /99 = %v", got)
	}
	_ = m.Delete(key4("0.0.0.0/0"))
	if m.Lookup(key4("11.0.0.0/32")) != nil {
		t.Error("lookup matched after the default route was deleted")
	}
	if m.Lookup([]byte{1}) != nil {
		t.Error("lookup with a short key matched")
	}
}

func TestLPMIPv6(t *testing.T) {
	m := NewLPMTrie(20, 4, 10)
	_ = m.Update(key6("2001:db8::/32"), v(1), 0)
	_ = m.Update(key6("2001:db8:1::/48"), v(2), 0)
	_ = m.Update(key6("::/0"), v(3), 0)
	for k, want := range map[string]byte{"2001:db8:1::5/128": 2, "2001:db8:2::5/128": 1, "fe80::1/128": 3} {
		if got := m.Lookup(key6(k)); got == nil || got[0] != want {
			t.Errorf("lookup %s = %v, want %d", k, got, want)
		}
	}
}

func TestLPMUpdateDelete(t *testing.T) {
	m := NewLPMTrie(8, 4, 2)
	if err := m.Update(key4("10.0.0.0/8"), v(1), 0); err != nil {
		t.Fatal(err)
	}
	// Bits past the prefix do not matter: the same prefix is replaced.
	if err := m.Update(LPMKey(8, []byte{10, 7, 7, 7}), v(2), 0); err != nil {
		t.Fatal(err)
	}
	if m.Len() != 1 {
		t.Fatalf("len %d, want 1", m.Len())
	}
	if got := m.Lookup(key4("10.0.0.1/32")); got[0] != 2 {
		t.Errorf("value %d, want 2", got[0])
	}
	if err := m.Update(key4("10.0.0.0/8"), v(3), UpdateNoExist); !errors.Is(err, ErrKeyExist) {
		t.Errorf("noexist on stored prefix: %v", err)
	}
	if err := m.Update(key4("11.0.0.0/8"), v(3), UpdateExist); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("exist on missing prefix: %v", err)
	}
	if err := m.Update(key4("10.0.0.0/8"), v(3), 3); !errors.Is(err, ErrInvalidFlags) {
		t.Errorf("flags 3: %v", err)
	}
	if err := m.Update(LPMKey(33, []byte{1, 2, 3, 4}), v(1), 0); !errors.Is(err, ErrInvalidKey) || Errno(err) != 22 {
		t.Errorf("prefix length 33: %v", err)
	}
	if err := m.Delete(LPMKey(33, []byte{1, 2, 3, 4})); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("delete prefix length 33: %v", err)
	}
	if err := m.Update([]byte{1}, v(1), 0); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short key: %v", err)
	}
	if err := m.Update(key4("11.0.0.0/8"), []byte{1}, 0); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("short value: %v", err)
	}
	if err := m.Update(key4("11.0.0.0/8"), v(4), 0); err != nil {
		t.Fatal(err)
	}
	if err := m.Update(key4("12.0.0.0/8"), v(5), 0); !errors.Is(err, ErrNoSpace) || Errno(err) != 28 {
		t.Errorf("update of full trie: %v", err)
	}
	// 6.1 and later: a full trie still takes replacements and honours flags.
	if err := m.Update(key4("11.0.0.0/8"), v(6), 0); err != nil {
		t.Errorf("replace in full trie: %v", err)
	}
	if err := m.Update(key4("11.0.0.0/8"), v(6), UpdateNoExist); !errors.Is(err, ErrKeyExist) {
		t.Errorf("noexist in full trie: %v", err)
	}
	if err := m.Update(key4("12.0.0.0/8"), v(6), UpdateExist); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("exist of missing in full trie: %v", err)
	}
	if err := m.Delete(key4("10.0.0.0/9")); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("delete of missing: %v", err)
	}
	if err := m.Delete(key4("10.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	if err := m.Update(key4("12.0.0.0/8"), v(5), 0); err != nil {
		t.Errorf("update after delete: %v", err)
	}
	if m.Type() != TypeLPMTrie || m.KeySize() != 8 || m.ValueSize() != 4 || m.MaxEntries() != 2 {
		t.Error("geometry")
	}
}

func TestLPMWalkOrder(t *testing.T) {
	m := NewLPMTrie(8, 4, 20)
	prefixes := []string{"192.168.0.0/16", "192.168.1.0/24", "192.168.0.0/24", "192.168.128.0/24", "10.0.0.0/8", "0.0.0.0/0"}
	for _, p := range prefixes {
		_ = m.Update(key4(p), v(1), 0)
	}
	want := []string{"10.0.0.0/8", "192.168.0.0/24", "192.168.1.0/24", "192.168.128.0/24", "192.168.0.0/16", "0.0.0.0/0"}
	wantKeys := make([][]byte, len(want))
	for i, w := range want {
		wantKeys[i] = key4(w)
	}
	got := m.Keys()
	if len(got) != len(want) {
		t.Fatalf("%d keys, want %d", len(got), len(want))
	}
	for i := range want {
		if string(got[i]) != string(wantKeys[i]) {
			t.Errorf("key %d = %v, want %s", i, got[i], want[i])
		}
	}
	// NextKey walks the same order, and wraps to ENOENT at the end.
	k, err := m.NextKey(nil)
	for i := 0; i < len(want); i++ {
		if err != nil || string(k) != string(wantKeys[i]) {
			t.Fatalf("step %d: %v, %v", i, k, err)
		}
		k, err = m.NextKey(k)
	}
	if !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("after the last key: %v", err)
	}
	// A key that is not stored starts over.
	if k, _ := m.NextKey(key4("1.2.3.4/32")); string(k) != string(wantKeys[0]) {
		t.Errorf("unknown key gave %v", k)
	}
	if k, _ := m.NextKey(LPMKey(77, []byte{1, 2, 3, 4})); string(k) != string(wantKeys[0]) {
		t.Errorf("bad prefix length gave %v", k)
	}
	if _, err := m.NextKey([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short key: %v", err)
	}
	if _, err := NewLPMTrie(8, 4, 1).NextKey(nil); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("empty trie: %v", err)
	}
}

func TestLPMNewPanics(t *testing.T) {
	for _, a := range [][3]uint32{{4, 1, 1}, {261, 1, 1}, {8, 0, 1}, {8, 1, 0}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("NewLPMTrie%v did not panic", a)
				}
			}()
			NewLPMTrie(a[0], a[1], a[2])
		}()
	}
	if binary.NativeEndian.Uint32(LPMKey(24, []byte{1})) != 24 {
		t.Error("LPMKey prefix length")
	}
}

func TestLPMLegacyFull(t *testing.T) {
	m := NewLPMTrie(8, 4, 1, LPMLegacyFull())
	if err := m.Update(key4("10.0.0.0/8"), v(1), 0); err != nil {
		t.Fatal(err)
	}
	for name, flags := range map[string]uint64{"replace": 0, "noexist": UpdateNoExist, "exist": UpdateExist} {
		if err := m.Update(key4("10.0.0.0/8"), v(2), flags); !errors.Is(err, ErrNoSpace) {
			t.Errorf("%s in full legacy trie: %v", name, err)
		}
	}
	if err := m.Update(key4("11.0.0.0/8"), v(2), UpdateExist); !errors.Is(err, ErrNoSpace) {
		t.Errorf("exist of missing in full legacy trie: %v", err)
	}
}
