package tetragondiff

import (
	"encoding/binary"
	"testing"
)

// TestUnpad checks that a perf sample is cut to the size the event states,
// and that a size which does not fit the sample is an error.
func TestUnpad(t *testing.T) {
	l := &Layout{size: span{off: 4, len: 4}, args: span{off: 16}}
	for _, tc := range []struct {
		name      string
		args, len int
		ok        bool
	}{
		{"no padding", 8, 24, true},
		{"seven bytes of padding", 5, 28, true},
		{"no arguments", 0, 16, true},
		{"more than padding", 4, 28, false},
		{"cut short", 9, 24, false},
		{"no header", 0, 15, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := make([]byte, tc.len)
			binary.LittleEndian.PutUint32(rec[4:], uint32(tc.args))
			got, err := l.Unpad(rec)
			if (err == nil) != tc.ok {
				t.Fatalf("error %v, want ok %v", err, tc.ok)
			}
			if tc.ok && len(got) != 16+tc.args {
				t.Errorf("%d bytes, want %d", len(got), 16+tc.args)
			}
		})
	}
}
