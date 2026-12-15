package bpf

import "testing"

func TestParseKernelVersion(t *testing.T) {
	tests := []struct {
		in   string
		want KernelVersion
		err  bool
	}{
		{"", KernelVersion{}, false},
		{"latest", KernelVersion{}, false},
		{"6.1", KernelVersion{6, 1}, false},
		{"5.10.0", KernelVersion{5, 10}, false},
		{"6.1.0-18-amd64", KernelVersion{6, 1}, false},
		{"4.19.316", KernelVersion{4, 19}, false},
		{"6.8.0-rc3", KernelVersion{6, 8}, false},
		{"6", KernelVersion{}, true},
		{"0.9", KernelVersion{}, true},
		{"x.y", KernelVersion{}, true},
		{"99999.1", KernelVersion{}, true},
	}
	for _, tt := range tests {
		got, err := ParseKernelVersion(tt.in)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ParseKernelVersion(%q) = %v, %v; want %v, err=%v", tt.in, got, err, tt.want, tt.err)
		}
	}
}

func TestKernelVersionCompare(t *testing.T) {
	v419 := KernelVersion{4, 19}
	v510 := KernelVersion{5, 10}
	v62 := KernelVersion{6, 2}
	v610 := KernelVersion{6, 10}
	latest := KernelVersion{}
	ordered := []KernelVersion{v419, v510, v62, v610, latest}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := a.Compare(b); got != want {
				t.Errorf("%v.Compare(%v) = %d, want %d", a, b, got, want)
			}
			if got := a.AtLeast(b); got != (want >= 0) {
				t.Errorf("%v.AtLeast(%v) = %v", a, b, got)
			}
		}
	}
	if latest.String() != "latest" || v610.String() != "6.10" {
		t.Errorf("String: %q %q", latest, v610)
	}
}
