package btf

import (
	"strings"
	"testing"
)

func TestFormatSynthetic(t *testing.T) {
	b := newBuilder()
	intT := b.int("int", 4)                                                     // 1
	longT := b.int("long", 8)                                                   // 2
	charT := b.int("char", 1)                                                   // 3
	task := b.compound(KindStruct, "task_struct", 16)                           // 4
	anon := b.compound(KindStruct, "", 8)                                       // 5
	un := b.compound(KindUnion, "u", 8)                                         // 6
	en := b.enum("color", "RED", "GREEN")                                       // 7
	anonEn := b.enum("", "A")                                                   // 8
	fwdS := b.add(KindFwd, "opaque", false, 0, 0)                               // 9
	fwdU := b.add(KindFwd, "opaque_u", true, 0, 0)                              // 10
	td := b.ref(KindTypedef, "pid_t", intT)                                     // 11
	pTask := b.ptr(task)                                                        // 12
	constChar := b.ref(KindConst, "", charT)                                    // 13
	pConstChar := b.ptr(constChar)                                              // 14
	arr := b.array(intT, intT, 16)                                              // 15
	pArr := b.ptr(arr)                                                          // 16
	arrP := b.array(pConstChar, intT, 4)                                        // 17
	voidP := b.ptr(0)                                                           // 18
	proto := b.proto(intT, [2]any{"a", voidP}, [2]any{"b", longT})              // 19
	pProto := b.ptr(proto)                                                      // 20
	fn := b.ref(KindFunc, "do_it", proto)                                       // 21
	noArgs := b.proto(0)                                                        // 22
	retPtr := b.proto(voidP, [2]any{"", intT})                                  // 23
	pRetPtr := b.ptr(retPtr)                                                    // 24
	constPtr := b.ref(KindConst, "", pTask)                                     // 25
	vol := b.ref(KindVolatile, "", intT)                                        // 26
	cvInt := b.ref(KindConst, "", vol)                                          // 27
	pp := b.ptr(pConstChar)                                                     // 28
	variadic := b.proto(intT, [2]any{"fmt", pConstChar}, [2]any{"", uint32(0)}) // 29
	vr := b.add(KindVar, "counter", false, 0, cvInt, LinkageGlobal)             // 30
	tag := b.ref(KindTypeTag, "user", intT)                                     // 31
	pTag := b.ptr(tag)                                                          // 32
	loop := b.ref(KindTypedef, "loop", 33)                                      // 33 → itself
	_ = loop
	spec := b.spec(t)

	cases := []struct {
		id   uint32
		want string
	}{
		{0, "void"},
		{intT, "int"},
		{longT, "long"},
		{task, "struct task_struct"},
		{anon, "struct {...}"},
		{un, "union u"},
		{en, "enum color"},
		{anonEn, "enum {...}"},
		{fwdS, "struct opaque"},
		{fwdU, "union opaque_u"},
		{td, "pid_t"},
		{pTask, "struct task_struct *"},
		{constChar, "const char"},
		{pConstChar, "const char *"},
		{arr, "int [16]"},
		{pArr, "int (*)[16]"},
		{arrP, "const char *[4]"},
		{voidP, "void *"},
		{proto, "int (void *, long)"},
		{pProto, "int (*)(void *, long)"},
		{fn, "int do_it(void *, long)"},
		{noArgs, "void (void)"},
		{pRetPtr, "void *(*)(int)"},
		{constPtr, "struct task_struct *const"},
		{cvInt, "const volatile int"},
		{pp, "const char **"},
		{variadic, "int (const char *, ...)"},
		{vr, "const volatile int counter"},
		{pTag, "int *"},
		{999, "?(999)"},
	}
	for _, c := range cases {
		if got := spec.Format(c.id); got != c.want {
			t.Errorf("Format(%d) = %q, want %q", c.id, got, c.want)
		}
	}
	if got := spec.Format(33); len(got) > 1000 {
		t.Errorf("cycle rendered %d bytes", len(got))
	}
}

// TestFormatFixtures checks the types of globals.c and basic.c against the C
// declarations they came from.
func TestFormatFixtures(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		want := map[string]map[string]string{
			"globals": {
				"d_init":   "volatile int d_init",
				"d_arr":    "volatile struct dd d_arr",
				"ro_init":  "const volatile int ro_init",
				"ro_name":  "const volatile char ro_name[8]",
				"bss_val":  "volatile int bss_val",
				"bss_arr":  "volatile long bss_arr[4]",
				"extra_ro": "const volatile int extra_ro",
			},
			"errors": {
				"counter": "volatile __u32 counter",
				"limit":   "const volatile __u32 limit",
			},
		}[name]
		spec := mustSpec(t, name, endian)
		for v, w := range want {
			ts := spec.TypesByName(v, KindVar)
			if len(ts) != 1 {
				t.Errorf("%s: %d VARs", v, len(ts))
				continue
			}
			if got := spec.Format(ts[0].ID); got != w {
				t.Errorf("%s: %q, want %q", v, got, w)
			}
		}
		// Every type formats without the placeholders of an unresolved or
		// runaway reference.
		for i := range spec.Types {
			if got := spec.Format(uint32(i)); strings.Contains(got, "?(") || strings.Contains(got, "...)") {
				t.Errorf("[%d] formats as %q", i, got)
			}
		}
	})
}

func TestFormatFuncsFixture(t *testing.T) {
	spec := mustSpec(t, "basic", "bpfel")
	// c_mix(...) and mix(...) are in basic.c; check the shape, not every
	// parameter: a name, parentheses and a C return type.
	for _, fn := range []string{"c_mix", "mix", "sock_sub"} {
		f := spec.Func(fn)
		if f == nil {
			t.Fatalf("%s missing", fn)
		}
		got := spec.Format(f.ID)
		if !strings.Contains(got, " "+fn+"(") || !strings.HasSuffix(got, ")") {
			t.Errorf("%s formats as %q", fn, got)
		}
	}
}
