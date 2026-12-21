package main

import "testing"

func TestProfileArch(t *testing.T) {
	for in, want := range map[string]string{"amd64": "x86_64", "arm64": "arm64"} {
		if got, err := profileArch(in); err != nil || got != want {
			t.Errorf("profileArch(%q) = %q, %v", in, got, err)
		}
	}

	if _, err := profileArch("mips"); err == nil {
		t.Error("no error for mips")
	}
}
