package tetragondiff

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

// TestKindPlans checks that the steps of the LSM, uprobe and sock cases reach
// the hooks they should, and that the steps outside the differential say why.
func TestKindPlans(t *testing.T) {
	tests := []struct {
		name    string
		hooks   int
		reached map[string][]int
		skipped []string
	}{
		{
			name: "lsm-observe", hooks: 1,
			reached: map[string][]int{"open-watched": {0}, "open-other": {0}},
		},
		{
			name: "uprobe-observe", hooks: 1,
			// The step that calls the target reaches the probe; the open does
			// not.
			reached: map[string][]int{"call-target": {0}, "no-target": nil},
		},
		{
			name: "sock-addr-port", hooks: 4,
			reached: map[string][]int{
				"connect-127-0-0-1-8080": {0, 1, 2, 3}, "connect-127-0-0-2-9090": {0, 1, 2, 3},
				"connect-127-0-0-1-9090": {0, 1, 2, 3}, "connect-unroutable": {0, 1, 2, 3},
				"connect-other-binary": {0, 1, 2, 3}, "connect-udp": nil,
			},
			skipped: []string{"connect-udp"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := LoadPlan(CorpusDir(), tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Hooks) != tc.hooks {
				t.Fatalf("%d hooks, want %d", len(p.Hooks), tc.hooks)
			}
			for _, st := range p.Steps {
				want, ok := tc.reached[st.Name]
				if !ok {
					t.Errorf("step %s is not in the table", st.Name)
					continue
				}
				if got := p.HooksFor(st); !slices.Equal(got, want) {
					t.Errorf("step %s reaches hooks %v, want %v", st.Name, got, want)
				}
			}
			var skipped []string
			for name := range p.Skipped {
				skipped = append(skipped, name)
			}
			slices.Sort(skipped)
			if !slices.Equal(skipped, tc.skipped) {
				t.Errorf("skipped steps %v, want %v", skipped, tc.skipped)
			}
			if p.RecordedKnown && tc.name != "sock-addr-port" {
				// One event of the policy for the step that the probe sees.
				if !p.Recorded[p.Steps[0].Name] {
					t.Errorf("the recorded run has no event for %s", p.Steps[0].Name)
				}
			}
		})
	}
}

func TestConnectingSock(t *testing.T) {
	sk, err := ConnectingSock("127.0.0.2:9090")
	if err != nil {
		t.Fatal(err)
	}
	if sk.Family != 2 || sk.Type != 1 || sk.Protocol != 6 || sk.State != 2 || sk.Dport != 9090 ||
		sk.Daddr != netip.MustParseAddr("127.0.0.2") || sk.Saddr != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("socket %+v", sk)
	}
	if sk, err = ConnectingSock("10.255.255.1:80"); err != nil || sk.Saddr.IsValid() {
		t.Errorf("a routed destination has no source address of the plan: %+v, %v", sk, err)
	}
	if _, err := ConnectingSock("nonsense"); err == nil {
		t.Error("an address without a port")
	}
}

func TestSockFromArgs(t *testing.T) {
	base, _ := ConnectingSock("127.0.0.1:8080")
	args := make([]byte, sockStatus+sockSize)
	copy(args[sockStatus:], []byte{127, 0, 0, 1})
	binary.LittleEndian.PutUint16(args[sockStatus+32:], 41234)
	got, ok := SockFromArgs(args, base)
	if !ok || got.Sport != 41234 || got.Saddr != netip.MustParseAddr("127.0.0.1") || got.Dport != 8080 {
		t.Errorf("got %+v, %v", got, ok)
	}
	if _, ok := SockFromArgs(args[:10], base); ok {
		t.Error("short arguments")
	}
	args[0] = 1
	if _, ok := SockFromArgs(args, base); ok {
		t.Error("an unreadable status")
	}
}

func TestMaskSockAddr(t *testing.T) {
	a := make([]byte, sockStatus+sockSize+4)
	b := make([]byte, len(a))
	for i := range a {
		a[i], b[i] = byte(i), byte(i)
	}
	// The addresses of the socket differ, and nothing else.
	for i := sockStatus + sockAddrOff; i < sockStatus+sockAddrOff+8; i++ {
		b[i] ^= 0xff
	}
	if slices.Equal(a, b) {
		t.Fatal("the arguments are the same")
	}
	if ma, mb := MaskSockAddr(a), MaskSockAddr(b); !slices.Equal(ma, mb) {
		t.Errorf("masked arguments differ:\n%s", HexDiff(ma, mb))
	}
	// Any other byte still shows.
	b[sockStatus+sockAddrOff+8] ^= 1
	if slices.Equal(MaskSockAddr(a), MaskSockAddr(b)) {
		t.Error("a byte next to the address is masked too")
	}
	if a[sockStatus+sockAddrOff] != byte(sockStatus+sockAddrOff) {
		t.Error("the argument slice was changed")
	}
}
