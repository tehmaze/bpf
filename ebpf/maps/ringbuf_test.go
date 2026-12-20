package maps

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func newRing(t *testing.T) *RingBuf {
	t.Helper()
	r, err := NewRingBuf(PageSize)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNewRingBufSizes(t *testing.T) {
	for _, tc := range []struct {
		size uint32
		ok   bool
	}{
		{0, false}, {1, false}, {4095, false}, {4096, true}, {8192, true},
		{12288, false}, {6144, false}, {1 << 16, true}, {1 << 30, true}, {1 << 31, false},
	} {
		if tc.size == 1<<30 && testing.Short() {
			continue
		}
		r, err := NewRingBuf(tc.size)
		if (err == nil) != tc.ok {
			t.Errorf("NewRingBuf(%d) error = %v, want ok=%v", tc.size, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalidSize) {
			t.Errorf("NewRingBuf(%d) error %v does not wrap ErrInvalidSize", tc.size, err)
		}
		if err == nil && (r.MaxEntries() != tc.size || r.KeySize() != 0 || r.ValueSize() != 0 || r.Type() != TypeRingBuf) {
			t.Errorf("NewRingBuf(%d) metadata %v %d %d %d", tc.size, r.Type(), r.KeySize(), r.ValueSize(), r.MaxEntries())
		}
	}
}

func TestRingBufMapOperations(t *testing.T) {
	r := newRing(t)
	if r.Lookup(nil) != nil || r.Lookup([]byte{0, 0, 0, 0}) != nil {
		t.Error("Lookup returned a value")
	}
	if err := r.Update(nil, nil, 0); !errors.Is(err, ErrInvalidOperation) {
		t.Errorf("Update = %v", err)
	}
	if err := r.Delete(nil); !errors.Is(err, ErrInvalidOperation) {
		t.Errorf("Delete = %v", err)
	}
}

func TestRingBufRecords(t *testing.T) {
	r := newRing(t)
	rd := r.Reader()
	submit := func(s string) {
		t.Helper()
		rec := r.Reserve(uint32(len(s)), 0)
		if rec == nil {
			t.Fatalf("Reserve(%d) failed", len(s))
		}
		copy(rec, s)
		if err := r.Submit(rec, 0); err != nil {
			t.Fatal(err)
		}
	}
	submit("one")
	if err := r.Output([]byte("two!"), 0); err != nil {
		t.Fatal(err)
	}
	disc := r.Reserve(5, 0)
	if err := r.Discard(disc, 0); err != nil {
		t.Fatal(err)
	}
	submit("")
	submit("three")

	// Sizes: 3+8 -> 16, 4+8 -> 16, 5+8 -> 16, 0+8 -> 8, 5+8 -> 16.
	if got := r.Query(RingBufProdPos); got != 72 {
		t.Errorf("producer position = %d, want 72", got)
	}
	if got := r.Query(RingBufAvailData); got != 72 {
		t.Errorf("available = %d, want 72", got)
	}
	var got []string
	for rec := range rd.All() {
		got = append(got, string(rec))
	}
	want := []string{"one", "two!", "", "three"}
	if len(got) != len(want) {
		t.Fatalf("records %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d = %q, want %q", i, got[i], want[i])
		}
	}
	if r.Query(RingBufConsPos) != 72 || r.Query(RingBufAvailData) != 0 || r.Query(RingBufRingSize) != PageSize || r.Query(9) != 0 {
		t.Errorf("positions after drain: cons %d avail %d size %d", r.Query(RingBufConsPos), r.Query(RingBufAvailData), r.Query(RingBufRingSize))
	}
	if rec, ok := rd.Read(); ok || rec != nil {
		t.Errorf("Read on an empty ring = %q, %v", rec, ok)
	}
}

func TestRingBufHeader(t *testing.T) {
	r := newRing(t)
	rec := r.Reserve(3, 0)
	if h := le32(r.data[0:]); h != 3|RingBufBusyBit {
		t.Errorf("busy header length = %#x", h)
	}
	if err := r.Submit(rec, 0); err != nil {
		t.Fatal(err)
	}
	if h := le32(r.data[0:]); h != 3 {
		t.Errorf("submitted header length = %#x", h)
	}
	rec = r.Reserve(7, 0)
	if err := r.Discard(rec, 0); err != nil {
		t.Fatal(err)
	}
	if h := le32(r.data[16:]); h != 7|RingBufDiscardBit {
		t.Errorf("discarded header length = %#x", h)
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func TestRingBufBusyRecordBlocksLaterOnes(t *testing.T) {
	r := newRing(t)
	rd := r.Reader()
	first := r.Reserve(4, 0)
	if err := r.Output([]byte("later"), 0); err != nil {
		t.Fatal(err)
	}
	if rec, ok := rd.Read(); ok {
		t.Fatalf("read %q past a busy record", rec)
	}
	copy(first, "head")
	if err := r.Submit(first, 0); err != nil {
		t.Fatal(err)
	}
	var got []string
	for rec := range rd.All() {
		got = append(got, string(rec))
	}
	if len(got) != 2 || got[0] != "head" || got[1] != "later" {
		t.Errorf("records %q", got)
	}
}

func TestRingBufReserveLimits(t *testing.T) {
	r := newRing(t)
	if r.Reserve(1, 1) != nil || r.Reserve(1, RingBufForceWakeup) != nil {
		t.Error("Reserve accepted non-zero flags")
	}
	if r.Reserve(maxRingBufRecord+1, 0) != nil {
		t.Error("Reserve accepted a record above the record limit")
	}
	if r.Reserve(PageSize-RingBufHeaderSize+1, 0) != nil {
		t.Error("Reserve accepted a record larger than the ring")
	}
	// The largest record fills the ring; the producer may not reach a full
	// area ahead of the consumer, so even that fails.
	if r.Reserve(PageSize-RingBufHeaderSize, 0) != nil {
		t.Error("Reserve filled the whole ring")
	}
	if rec := r.Reserve(PageSize-2*RingBufHeaderSize, 0); rec == nil {
		t.Error("Reserve of the largest record failed")
	}
}

func TestRingBufFull(t *testing.T) {
	r := newRing(t)
	rd := r.Reader()
	payload := make([]byte, 24) // 32 bytes with the header
	n := 0
	for r.Output(payload, 0) == nil {
		n++
	}
	if n != PageSize/32-1 {
		t.Errorf("%d records fit, want %d", n, PageSize/32-1)
	}
	if err := r.Output(payload, 0); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Output on a full ring = %v", err)
	}
	if r.Reserve(24, 0) != nil {
		t.Error("Reserve on a full ring")
	}
	if _, ok := rd.Read(); !ok {
		t.Fatal("nothing to read")
	}
	if err := r.Output(payload, 0); err != nil {
		t.Errorf("Output after a read: %v", err)
	}
}

func TestRingBufWrapAround(t *testing.T) {
	r := newRing(t)
	rd := r.Reader()
	// Advance close to the end of the area, then write records that
	// straddle it, through Reserve and through Output.
	pad := make([]byte, 1000)
	for range 3 {
		if err := r.Output(pad, 0); err != nil {
			t.Fatal(err)
		}
		if _, ok := rd.Read(); !ok {
			t.Fatal("nothing to read")
		}
	}
	for i, size := range []int{40, 100, 5, 0, 300} {
		want := bytes.Repeat([]byte{byte('a' + i)}, size)
		if i%2 == 0 {
			rec := r.Reserve(uint32(size), 0)
			if rec == nil {
				t.Fatalf("Reserve(%d) failed", size)
			}
			copy(rec, want)
			if err := r.Submit(rec, 0); err != nil {
				t.Fatal(err)
			}
		} else if err := r.Output(want, 0); err != nil {
			t.Fatal(err)
		}
		got, ok := rd.Read()
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("record %d = %v, %v; want %d bytes of %c", i, got, ok, size, rune('a'+i))
		}
	}
}

func TestRingBufWrapAroundPayload(t *testing.T) {
	r := newRing(t)
	rd := r.Reader()
	// Put the header 8 bytes before the end so the payload wraps.
	for range 2 {
		if err := r.Output(make([]byte, 2040), 0); err != nil { // 2048 each
			t.Fatal(err)
		}
		if _, ok := rd.Read(); !ok {
			t.Fatal("nothing to read")
		}
	}
	if r.Query(RingBufProdPos) != PageSize {
		t.Fatalf("producer position %d", r.Query(RingBufProdPos))
	}
	if err := r.Output(make([]byte, 2040), 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := rd.Read(); !ok {
		t.Fatal("nothing to read")
	}
	// Producer is at 3*2048 = 6144, offset 2048; move to offset 4080, so that the payload starts 8 bytes before the end.
	if err := r.Output(make([]byte, 2024), 0); err != nil { // 2032
		t.Fatal(err)
	}
	if _, ok := rd.Read(); !ok {
		t.Fatal("nothing to read")
	}
	want := []byte("straddles the end of the area")
	rec := r.Reserve(uint32(len(want)), 0)
	if rec == nil {
		t.Fatal("Reserve failed")
	}
	copy(rec, want)
	if err := r.Submit(rec, 0); err != nil {
		t.Fatal(err)
	}
	if got, ok := rd.Read(); !ok || !bytes.Equal(got, want) {
		t.Errorf("record = %q, %v", got, ok)
	}
}

func TestRingBufSubmitErrors(t *testing.T) {
	r := newRing(t)
	other := newRing(t)
	rec := r.Reserve(8, 0)
	if err := other.Submit(rec, 0); !errors.Is(err, ErrNotReserved) {
		t.Errorf("Submit to another ring = %v", err)
	}
	if err := r.Submit(rec[1:], 0); !errors.Is(err, ErrNotReserved) {
		t.Errorf("Submit of a sub-slice = %v", err)
	}
	if err := r.Submit(nil, 0); !errors.Is(err, ErrNotReserved) {
		t.Errorf("Submit(nil) = %v", err)
	}
	if err := r.Submit(rec, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Submit(rec, 0); !errors.Is(err, ErrNotReserved) {
		t.Errorf("second Submit = %v", err)
	}
	if err := r.Discard(rec, 0); !errors.Is(err, ErrNotReserved) {
		t.Errorf("Discard after Submit = %v", err)
	}
}

func TestRingBufOutputFlags(t *testing.T) {
	r := newRing(t)
	for _, flags := range []uint64{0, RingBufNoWakeup, RingBufForceWakeup, RingBufNoWakeup | RingBufForceWakeup} {
		if err := r.Output([]byte("x"), flags); err != nil {
			t.Errorf("Output flags %d: %v", flags, err)
		}
	}
	for _, flags := range []uint64{4, 8, 1 << 32} {
		if err := r.Output([]byte("x"), flags); !errors.Is(err, ErrInvalidFlags) {
			t.Errorf("Output flags %#x = %v, want ErrInvalidFlags", flags, err)
		}
	}
	if err := r.Output(make([]byte, 1<<20), 0); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Output of a huge record = %v", err)
	}
}

func TestRingBufWakeup(t *testing.T) {
	woken := func(r *RingBuf) bool {
		select {
		case <-r.Reader().Wakeup():
			return true
		default:
			return false
		}
	}
	r := newRing(t)
	if err := r.Output([]byte("a"), 0); err != nil || !woken(r) {
		t.Errorf("a record the consumer waits for did not wake it: %v", err)
	}
	if err := r.Output([]byte("b"), 0); err != nil || woken(r) {
		t.Errorf("a record behind unread data woke the consumer: %v", err)
	}
	if err := r.Output([]byte("c"), RingBufForceWakeup); err != nil || !woken(r) {
		t.Errorf("forced wakeup missing: %v", err)
	}
	r = newRing(t)
	if err := r.Output([]byte("a"), RingBufNoWakeup); err != nil || woken(r) {
		t.Errorf("no-wakeup record woke the consumer: %v", err)
	}
}

func TestRingBufReadersShareRecords(t *testing.T) {
	r := newRing(t)
	for i := range 10 {
		if err := r.Output([]byte{byte(i)}, 0); err != nil {
			t.Fatal(err)
		}
	}
	a, b := r.Reader(), r.Reader()
	var got []byte
	for i := range 10 {
		rd := a
		if i%2 == 1 {
			rd = b
		}
		rec, ok := rd.Read()
		if !ok {
			t.Fatalf("record %d missing", i)
		}
		got = append(got, rec...)
	}
	if !bytes.Equal(got, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
		t.Errorf("records %v", got)
	}
}

func TestRingBufConcurrent(t *testing.T) {
	r, err := NewRingBuf(1 << 16)
	if err != nil {
		t.Fatal(err)
	}
	const producers, perProducer = 8, 500
	var wg sync.WaitGroup
	for p := range producers {
		wg.Go(func() {
			for i := range perProducer {
				payload := []byte{byte(p), byte(i), byte(i >> 8), 0xaa, 0xbb}
				for {
					rec := r.Reserve(uint32(len(payload)), 0)
					if rec == nil {
						time.Sleep(time.Microsecond)
						continue
					}
					copy(rec, payload)
					if i%7 == 3 {
						if err := r.Discard(rec, 0); err != nil {
							t.Error(err)
						}
					} else if err := r.Submit(rec, 0); err != nil {
						t.Error(err)
					}
					break
				}
			}
		})
	}
	done := make(chan struct{})
	last := make([]int, producers)
	for p := range last {
		last[p] = -1
	}
	go func() {
		defer close(done)
		rd := r.Reader()
		want := 0
		for range producers {
			for i := range perProducer {
				if i%7 != 3 {
					want++
				}
			}
		}
		total := 0
		for total < want {
			rec, ok := rd.Read()
			if !ok {
				time.Sleep(time.Microsecond)
				continue
			}
			p, i := int(rec[0]), int(rec[1])|int(rec[2])<<8
			if rec[3] != 0xaa || rec[4] != 0xbb || i%7 == 3 || i <= last[p] {
				t.Errorf("bad record %v after %d", rec, last[p])
				return
			}
			last[p] = i
			total++
		}
	}()
	wg.Wait()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("consumer did not finish")
	}
}
