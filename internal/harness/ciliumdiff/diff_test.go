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
			name: "per-CPU: CPU 0 against the interpreter, other CPUs unchanged",
			k:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3)), enc()}})),
			v:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3))}})),
		},
		{
			name: "per-CPU: CPU 0 differs",
			k:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3)), enc()}})),
			v:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 8))}})),
			want: []string{"id: kernel 3", "interpreter 8"},
		},
		{
			name: "per-CPU: another CPU changed",
			k:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3)), enc(Set("id", 4))}})),
			v:    result(dumpOf(true), dumpOf(true, Entry{Key: key(1), Values: [][]byte{enc(Set("id", 3))}})),
			want: []string{"CPU 1 changed"},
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

func TestCompareRelativeClock(t *testing.T) {
	ty, enc := diffFixture(t)
	one := func(v []byte) Dump { return dumpOf(false, Entry{Key: key(1), Values: [][]byte{v}}) }
	empty := dumpOf(false)
	rel := Masks{Values: []Mask{{Map: "m", Path: "id", Reason: "clock seconds", Relative: true}}}
	run := func(id uint32, now [2]uint64) *Result {
		r := result(empty, one(enc(Set("id", id))))
		r.Now = now
		return r
	}
	tests := []struct {
		name string
		k, v *Result
		want bool // agreement
	}{
		{"same distance", run(61, [2]uint64{1, 1}), run(1060, [2]uint64{1000, 1000}), true},
		{"the kernel's clock ticked during the run", run(61, [2]uint64{0, 1}), run(1060, [2]uint64{1000, 1000}), true},
		{"different distance", run(65, [2]uint64{1, 1}), run(1060, [2]uint64{1000, 1000}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Compare(tc.k, tc.v, ty, rel)
			if r.Equal() != tc.want {
				t.Errorf("Equal = %v, want %v:\n%s", r.Equal(), tc.want, r)
			}
			if tc.want && len(r.Unused) != 0 {
				t.Errorf("the mask applied but is reported unused: %v", r.Unused)
			}
		})
	}
}

func TestCompareRelativeClockUnchanged(t *testing.T) {
	ty, enc := diffFixture(t)
	one := func(id uint32) Dump {
		return dumpOf(false, Entry{Key: key(1), Values: [][]byte{enc(Set("id", id))}})
	}
	rel := Masks{Values: []Mask{{Map: "m", Path: "id", Reason: "clock seconds", Relative: true}}}
	// The entry was written in an earlier step, at kernel 5 and interpreter
	// 1000; now the clocks are 6 and 1000, which is a different distance.
	run := func(kid, iid uint32) (*Result, *Result) {
		k := result(one(kid), one(kid))
		k.Now = [2]uint64{6, 6}
		v := result(one(iid), one(iid))
		v.Now = [2]uint64{1000, 1000}
		return k, v
	}
	k, v := run(65, 1060)
	if r := Compare(k, v, ty, rel); !r.Equal() {
		t.Errorf("fields that neither side changed disagree:\n%s", r)
	}
	// Changed in this step, the field is judged against the clocks.
	k, v = run(65, 1060)
	k.After = one(70)
	if r := Compare(k, v, ty, rel); r.Equal() {
		t.Errorf("a field that changed in this step agrees at a different distance")
	}
}

func TestCompareDataSectionVariables(t *testing.T) {
	ty, enc := diffFixture(t)
	outer := ty.Maps["m"].Value
	ty.Maps["m"] = MapTypes{Key: tU32, Vars: []VarSpan{{Name: "scratch", Off: 8, Size: 48, Type: outer}}}
	val := func(id uint32) []byte {
		v := make([]byte, 64)
		copy(v[8:], enc(Set("id", id)))
		return v
	}
	d := func(id uint32) Dump { return dumpOf(false, Entry{Key: key(0), Values: [][]byte{val(id)}}) }
	k, v := result(dumpOf(false), d(1)), result(dumpOf(false), d(2))
	if r := Compare(k, v, ty, Masks{}); r.Equal() || !strings.Contains(r.String(), "scratch.id: kernel 1") {
		t.Errorf("the field of the variable is not named:\n%s", r)
	}
	if r := Compare(k, v, ty, Masks{Values: []Mask{{Map: "m", Path: "scratch.id", Reason: "test"}}}); !r.Equal() {
		t.Errorf("masked by variable path:\n%s", r)
	}
}
