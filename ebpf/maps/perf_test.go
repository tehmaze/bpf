package maps

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestPerfEventArrayMetadata(t *testing.T) {
	a := NewPerfEventArray(4)
	if a.Type() != TypePerfEventArray || a.KeySize() != 4 || a.ValueSize() != 4 || a.MaxEntries() != 4 {
		t.Errorf("metadata %v %d %d %d", a.Type(), a.KeySize(), a.ValueSize(), a.MaxEntries())
	}
	if a.Lookup(key(0)) != nil {
		t.Error("Lookup of an empty slot returned a value")
	}
	if err := a.Update(key(0), key(0), 0); !errors.Is(err, ErrInvalidOperation) {
		t.Errorf("Update = %v", err)
	}
	if err := a.Delete(key(0)); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("Delete of an empty slot = %v", err)
	}
	if err := a.Delete([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Delete with a short key = %v", err)
	}
	if err := a.Delete(key(4)); !errors.Is(err, ErrFull) {
		t.Errorf("Delete out of range = %v", err)
	}
	if err := a.Attach(4, 64); !errors.Is(err, ErrFull) {
		t.Errorf("Attach out of range = %v", err)
	}
	if err := a.Attach(0, 0); !errors.Is(err, ErrInvalidSize) {
		t.Errorf("Attach of size 0 = %v", err)
	}
	if err := a.Attach(1, 64); err != nil {
		t.Fatal(err)
	}
	id := a.Lookup(key(1))
	if len(id) != 4 || a.Lookup(key(0)) != nil || a.Lookup(key(9)) != nil || a.Lookup([]byte{1}) != nil {
		t.Errorf("Lookup after Attach: %v", id)
	}
	if err := a.Delete(key(1)); err != nil || a.Lookup(key(1)) != nil {
		t.Errorf("Delete = %v", err)
	}
}

func TestPerfOutputErrors(t *testing.T) {
	a := NewPerfEventArray(2)
	if err := a.Attach(0, 64); err != nil {
		t.Fatal(err)
	}
	if err := a.Attach(1, 64); err != nil {
		t.Fatal(err)
	}
	if err := a.Detach(1); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		index, cpu uint32
		want       error
	}{
		{"ok", 0, 0, nil},
		{"index out of range", 2, 0, ErrFull},
		{"empty slot", 1, 1, ErrKeyNotExist},
		{"other CPU", 0, 1, ErrWrongCPU},
	} {
		err := a.Output(tc.index, tc.cpu, []byte("x"))
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestPerfSamplesAndLost(t *testing.T) {
	a := NewPerfEventArray(2)
	// A 12-byte sample takes 8 + 4 + 12 = 24 bytes.
	if err := a.Attach(0, 3*24); err != nil {
		t.Fatal(err)
	}
	if err := a.Attach(1, 1024); err != nil {
		t.Fatal(err)
	}
	rd := a.Reader()
	sample := func(c byte) []byte { return bytes.Repeat([]byte{c}, 12) }
	for _, c := range []byte("abc") {
		if err := a.Output(0, 0, sample(c)); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := a.Output(0, 0, sample('x')); !errors.Is(err, ErrNoSpace) {
			t.Fatalf("Output on a full buffer = %v", err)
		}
	}
	if a.Lost(0) != 2 || a.Lost(1) != 0 || a.Lost(7) != 0 {
		t.Errorf("lost = %d %d", a.Lost(0), a.Lost(1))
	}
	if err := a.Output(1, 1, []byte("cpu1")); err != nil {
		t.Fatal(err)
	}
	var got []PerfRecord
	for rec := range rd.All() {
		got = append(got, rec)
	}
	// Round robin: slot 0 first, then slot 1, then back to slot 0.
	if len(got) != 4 {
		t.Fatalf("%d records, want 4: %+v", len(got), got)
	}
	if got[0].CPU != 0 || !bytes.Equal(got[0].Raw, sample('a')) {
		t.Errorf("record 0 = %+v", got[0])
	}
	if got[1].CPU != 1 || len(got[1].Raw) != 4 || string(got[1].Raw) != "cpu1" {
		t.Errorf("record 1 = %+v", got[1])
	}
	if got[2].CPU != 0 || !bytes.Equal(got[2].Raw, sample('b')) || !bytes.Equal(got[3].Raw, sample('c')) {
		t.Errorf("records 2, 3 = %+v %+v", got[2], got[3])
	}
	// Room again: a lost record precedes the next sample.
	if err := a.Output(0, 0, sample('d')); err != nil {
		t.Fatal(err)
	}
	rec, ok := rd.Read()
	if !ok || rec.Lost != 2 || rec.Raw != nil || rec.CPU != 0 {
		t.Errorf("lost record = %+v, %v", rec, ok)
	}
	if rec, ok = rd.Read(); !ok || !bytes.Equal(rec.Raw, sample('d')) {
		t.Errorf("sample after loss = %+v, %v", rec, ok)
	}
	if _, ok = rd.Read(); ok {
		t.Error("more records than written")
	}
}

func TestPerfPadding(t *testing.T) {
	a := NewPerfEventArray(1)
	if err := a.AttachAll(4096); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]int{0: 4, 1: 4, 4: 4, 5: 12, 12: 12, 13: 20} {
		if err := a.Output(0, 0, bytes.Repeat([]byte{1}, n)); err != nil {
			t.Fatal(err)
		}
		rec, _ := a.Reader().Read()
		if len(rec.Raw) != want || !bytes.Equal(rec.Raw[:n], bytes.Repeat([]byte{1}, n)) {
			t.Errorf("sample of %d bytes read back as %d bytes %v, want %d", n, len(rec.Raw), rec.Raw, want)
		}
		for _, b := range rec.Raw[n:] {
			if b != 0 {
				t.Errorf("padding of %d bytes is not zero: %v", n, rec.Raw)
			}
		}
	}
}

func TestPerfWakeupAndReattach(t *testing.T) {
	a := NewPerfEventArray(1)
	if err := a.Attach(0, 64); err != nil {
		t.Fatal(err)
	}
	if err := a.Output(0, 0, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.Reader().Wakeup():
	default:
		t.Error("no wakeup after a sample")
	}
	first := a.Lookup(key(0))
	if err := a.Attach(0, 64); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, a.Lookup(key(0))) {
		t.Error("a new buffer kept the id of the old one")
	}
	if _, ok := a.Reader().Read(); ok {
		t.Error("a new buffer kept the old samples")
	}
}

func TestPerfConcurrent(t *testing.T) {
	const cpus, perCPU = 4, 300
	a := NewPerfEventArray(cpus)
	if err := a.AttachAll(1 << 20); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for c := range uint32(cpus) {
		wg.Go(func() {
			for i := range perCPU {
				if err := a.Output(c, c, []byte{byte(c), byte(i), byte(i >> 8)}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	seen := make([]int, cpus)
	rd := a.Reader()
	wg.Go(func() {
		total := 0
		for total < cpus*perCPU {
			rec, ok := rd.Read()
			if !ok {
				continue
			}
			c := int(rec.CPU)
			if int(rec.Raw[0]) != c || int(rec.Raw[1])|int(rec.Raw[2])<<8 != seen[c] {
				t.Errorf("cpu %d record %v out of order", c, rec.Raw)
				return
			}
			seen[c]++
			total++
		}
	})
	wg.Wait()
}
