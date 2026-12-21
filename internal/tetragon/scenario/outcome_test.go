package scenario

import "testing"

func TestParseHelperResult(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		want      *HelperResult
	}{
		{"none", "", nil},
		{"not json", "hello\nworld\n", nil},
		{"one line", `{"op":"open","ret":3,"errno":0}` + "\n", &HelperResult{Op: "open", Ret: 3}},
		{"last wins", `{"op":"noop"}` + "\n" + `{"op":"write","ret":-1,"errno":1,"errname":"EPERM"}` + "\n",
			&HelperResult{Op: "write", Ret: -1, Errno: 1, ErrName: "EPERM"}},
		{"json without op", `{"x":1}` + "\n", nil},
		{"noise after", `{"op":"open","ret":3}` + "\nbye\n", &HelperResult{Op: "open", Ret: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseHelperResult(tc.out)
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("got %+v, want none", got)
			case tc.want != nil && (got == nil || got.Op != tc.want.Op || got.Ret != tc.want.Ret ||
				got.Errno != tc.want.Errno || got.ErrName != tc.want.ErrName):
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestReadOutcomes(t *testing.T) {
	o, err := ReadOutcomes([]byte(`{"scenario":"s","tetragon":{"pid":7},"steps":[
		{"name":"a","exit_code":-1,"signal":"SIGKILL"},
		{"name":"b","exit_code":0,"result":{"op":"unlink","ret":-1,"errno":1,"errname":"EPERM"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a, ok := o.Step("a")
	if sig, killed := a.Killed(); !ok || !killed || sig != "SIGKILL" {
		t.Errorf("step a: %+v", a)
	}
	b, _ := o.Step("b")
	if _, killed := b.Killed(); killed || b.Result == nil || b.Result.ErrName != "EPERM" {
		t.Errorf("step b: %+v", b)
	}
	if _, ok := o.Step("c"); ok {
		t.Error("found a step that is not there")
	}
	if _, err := ReadOutcomes([]byte("{")); err == nil {
		t.Error("accepted broken JSON")
	}
}
