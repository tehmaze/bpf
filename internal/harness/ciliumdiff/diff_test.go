package ciliumdiff

import (
	"strings"
	"testing"
)

// diffFixture builds the pieces of a comparison over the "outer" type of
// testSpec as the value of a map "m" with a u32 key.
func diffFixture(t *testing.T) (Types, func(assigns ...Assign) []byte) {
	t.Helper()
	b := testSpec()
	f := NewFields(b)
	id := outerID(b)
	enc := func(assigns ...Assign) []byte {
		v, err := f.Encode(id, assigns...)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	return Types{Fields: f, Maps: map[string]MapTypes{"m": {Key: tU32, Value: id}}}, enc
}

func key(n byte) []byte { return []byte{n, 0, 0, 0} }

func dumpOf(perCPU bool, entries ...Entry) Dump {
	d := Dump{"m": {Name: "m", PerCPU: perCPU, Entries: entries}}
	d.Sort()
	return d
}

func result(before, after Dump) *Result {
	return &Result{Ret: 7, DataOut: []byte{1, 2, 3}, Before: before, After: after}
}

func TestCompare(t *testing.T) {
	ty, enc := diffFixture(t)
	one := func(v []byte) Dump { return dumpOf(false, Entry{Key: key(1), Values: [][]byte{v}}) }
	empty := dumpOf(false)
	pad := enc()
	pad[39] = 1

	tests := []struct {
		name   string
		k, v   *Result
		masks  Masks
		want   []string // substrings of the report; none means equal
		unused int
	}{
		{
			name: "equal",
			k:    result(empty, one(enc(Set("id", 1)))),
			v:    result(empty, one(enc(Set("id", 1)))),
		},
		{
			name: "return value and packet",
			k:    result(empty, empty),
			v:    &Result{Ret: 2, DataOut: []byte{1, 2, 4}, Before: empty, After: empty},
			want: []string{"return value: kernel 7, interpreter 2", "data_out: kernel 3 bytes, interpreter 3 bytes, first difference at offset 2"},
		},
		{
			name: "ctx field",
			k:    &Result{Ctx: CtxOut{Mark: 5}, Before: empty, After: empty},
			v:    &Result{Ctx: CtxOut{Mark: 6}, Before: empty, After: empty},
			want: []string{"Mark: kernel 0x5, interpreter 0x6"},
		},
		{
			name: "field differs, named by path",
			k:    result(empty, one(enc(Set("pair[1].port", BE16(80))))),
			v:    result(empty, one(enc(Set("pair[1].port", BE16(81))))),
			want: []string{"map m", "pair[1].port: kernel", "key {1}"},
		},
		{
			name: "key only on one side",
			k:    result(empty, one(enc(Set("id", 9)))),
			v:    result(empty, empty),
			want: []string{"only in the kernel", "id=9"},
		},
		{
			name:  "masked field is ignored",
			k:     result(empty, one(enc(Set("id", 100)))),
			v:     result(empty, one(enc(Set("id", 200)))),
			masks: Masks{Values: []Mask{{Map: "m", Path: "id", Reason: "time"}}},
		},
		{
			name:   "mask that matches nothing is reported",
			k:      result(empty, one(enc())),
			v:      result(empty, one(enc())),
			masks:  Masks{Values: []Mask{{Map: "m", Path: "off", Reason: "never differs"}}},
			unused: 1,
		},
		{
			name: "bytes between the fields differ",
			k:    result(empty, one(pad)),
			v:    result(empty, one(enc())),
			want: []string{"bytes outside the fields differ"},
		},
		{
			name: "per-CPU values compare as sums",
			k:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3)), enc(Set("id", 4))}})),
			v:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 7))}})),
		},
		{
			name: "per-CPU sums differ",
			k:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3)), enc(Set("id", 4))}})),
			v:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 8))}})),
			want: []string{"id: kernel 7", "interpreter 8"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Compare(tc.k, tc.v, ty, tc.masks)
			out := r.String()
			if len(tc.want) == 0 && !r.Equal() {
				t.Errorf("want agreement, got\n%s", out)
			}
			if len(tc.want) > 0 && r.Equal() {
				t.Errorf("want a difference, got\n%s", out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("report lacks %q:\n%s", w, out)
				}
			}
			if len(r.Unused) != tc.unused {
				t.Errorf("unused masks = %v, want %d", r.Unused, tc.unused)
			}
		})
	}
}

func TestCompareChanges(t *testing.T) {
	ty, enc := diffFixture(t)
	before := dumpOf(false, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 1))}}, Entry{Key: key(2), Values: [][]byte{enc()}})
	after := dumpOf(false, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 2))}}, Entry{Key: key(3), Values: [][]byte{enc()}})
	r := Compare(result(before, after), result(before, after), ty, Masks{})
	if !r.Equal() {
		t.Fatal(r)
	}
	if len(r.Changes) != 1 || !strings.Contains(r.Changes[0], "+1 -1 ~1 | +1 -1 ~1") {
		t.Errorf("changes = %q", r.Changes)
	}
}
