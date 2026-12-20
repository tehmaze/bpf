package maps

import (
	"errors"
	"slices"
	"sync"
	"testing"
)

func v(b byte) []byte { return []byte{b, 0, 0, 0} }

func TestQueueStackOrder(t *testing.T) {
	tests := []struct {
		name string
		mk   func() interface {
			Map
			Push([]byte, uint64) error
			Pop() ([]byte, error)
			Peek() ([]byte, error)
		}
		wantPops []byte
		wantPeek byte
	}{
		{"queue", func() interface {
			Map
			Push([]byte, uint64) error
			Pop() ([]byte, error)
			Peek() ([]byte, error)
		} {
			return NewQueue(4, 4)
		}, []byte{1, 2, 3}, 1},
		{"stack", func() interface {
			Map
			Push([]byte, uint64) error
			Pop() ([]byte, error)
			Peek() ([]byte, error)
		} {
			return NewStack(4, 4)
		}, []byte{3, 2, 1}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.mk()
			if _, err := m.Pop(); !errors.Is(err, ErrKeyNotExist) || Errno(err) != 2 {
				t.Errorf("pop of empty: %v", err)
			}
			if _, err := m.Peek(); !errors.Is(err, ErrKeyNotExist) {
				t.Errorf("peek of empty: %v", err)
			}
			if m.Lookup(nil) != nil {
				t.Error("lookup of empty returned a value")
			}
			for i := byte(1); i <= 3; i++ {
				if err := m.Update(nil, v(i), UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			if got := m.Lookup(nil); got == nil || got[0] != tt.wantPeek {
				t.Errorf("lookup = %v, want %d", got, tt.wantPeek)
			}
			p, err := m.Peek()
			if err != nil || p[0] != tt.wantPeek {
				t.Errorf("peek = %v, %v", p, err)
			}
			var got []byte
			for range 3 {
				p, err := m.Pop()
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, p[0])
			}
			if !slices.Equal(got, tt.wantPops) {
				t.Errorf("pops %v, want %v", got, tt.wantPops)
			}
		})
	}
}

func TestQueueStackFullAndFlags(t *testing.T) {
	for _, name := range []string{"queue", "stack"} {
		t.Run(name, func(t *testing.T) {
			var m interface {
				Map
				Push([]byte, uint64) error
				Pop() ([]byte, error)
			}
			if name == "queue" {
				m = NewQueue(4, 2)
			} else {
				m = NewStack(4, 2)
			}
			for _, b := range []byte{1, 2} {
				if err := m.Push(v(b), 0); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Push(v(3), 0); !errors.Is(err, ErrFull) || Errno(err) != 7 {
				t.Errorf("push to full: %v", err)
			}
			for _, f := range []uint64{1, 3, 4} {
				if err := m.Push(v(3), f); !errors.Is(err, ErrInvalidFlags) || Errno(err) != 22 {
					t.Errorf("flags %d: %v", f, err)
				}
			}
			if err := m.Push(v(3), UpdateReplace); err != nil {
				t.Fatalf("replace push: %v", err)
			}
			// The oldest element (1) is gone in both maps.
			a, _ := m.Pop()
			b, _ := m.Pop()
			var want [2]byte
			if name == "queue" {
				want = [2]byte{2, 3}
			} else {
				want = [2]byte{3, 2}
			}
			if a[0] != want[0] || b[0] != want[1] {
				t.Errorf("after replace popped %d, %d; want %v", a[0], b[0], want)
			}
			if _, err := m.Pop(); !errors.Is(err, ErrKeyNotExist) {
				t.Errorf("pop of drained: %v", err)
			}
		})
	}
}

func TestQueueErrors(t *testing.T) {
	q := NewQueue(4, 2)
	if q.KeySize() != 0 || q.ValueSize() != 4 || q.MaxEntries() != 2 || q.Type() != TypeQueue {
		t.Error("queue geometry")
	}
	if NewStack(1, 1).Type() != TypeStack {
		t.Error("stack type")
	}
	if err := q.Delete(nil); Errno(err) != 22 {
		t.Errorf("delete: %v", err)
	}
	if err := q.Update([]byte{1}, v(1), 0); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("update with key: %v", err)
	}
	if q.Lookup([]byte{1}) != nil {
		t.Error("lookup with key")
	}
	if err := q.Push([]byte{1}, 0); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("short value: %v", err)
	}
	for _, f := range []func(){func() { NewQueue(0, 1) }, func() { NewStack(1, 0) }} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("constructor did not panic")
				}
			}()
			f()
		}()
	}
}

func TestQueuePeekCopies(t *testing.T) {
	q := NewQueue(4, 2)
	in := v(7)
	_ = q.Push(in, 0)
	in[0] = 9
	p, _ := q.Peek()
	p[0] = 5
	if got, _ := q.Pop(); got[0] != 7 {
		t.Errorf("stored value changed to %d", got[0])
	}
}

func TestQueueLongRun(t *testing.T) {
	q := NewQueue(4, 1000)
	next, want := byte(0), byte(0)
	for i := range 1000 {
		if i%3 != 2 {
			_ = q.Push(v(next), UpdateReplace)
			next++
		} else {
			got, err := q.Pop()
			if err != nil {
				t.Fatal(err)
			}
			if got[0] != want {
				t.Fatalf("pop %d = %d, want %d", i, got[0], want)
			}
			want++
		}
	}
}

func TestQueueConcurrent(t *testing.T) {
	q := NewQueue(4, 64)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 500 {
				_ = q.Push(v(byte(i)), UpdateReplace)
				_, _ = q.Peek()
				_, _ = q.Pop()
			}
		}()
	}
	wg.Wait()
	if q.Len() > 64 {
		t.Errorf("len %d", q.Len())
	}
}
