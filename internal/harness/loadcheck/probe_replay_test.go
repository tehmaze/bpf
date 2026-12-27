package loadcheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/kernel"
)

// fixture is the content of one file of testdata/probe/<kernel>/: what the
// probes of one category saw on a real kernel.
type fixture struct {
	Kernel  string        `json:"kernel"`
	Release string        `json:"release"`
	Records []probeRecord `json:"records"`
}

// TestProbeReplay is oracle 10: the errnos and verifier logs that the probes
// saw on the oldest and the newest kernel of the matrix are replayed through
// the classifier, offline. Each record must classify as it did on the
// kernel. The recordings are made by gen.sh in testdata/probe.
func TestProbeReplay(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join("testdata", "probe", "*"))
	var replayed int
	for _, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var fx fixture
			if err := json.Unmarshal(raw, &fx); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			t.Run(filepath.Base(dir)+"/"+strings.TrimSuffix(filepath.Base(file), ".json"), func(t *testing.T) {
				for _, r := range fx.Records {
					v := classify(r)
					if v.State.String() != r.State || v.Value != r.Value {
						t.Errorf("%s (%s): classified %v (value %d), recorded %s (value %d)\n  why: %s",
							r.Key, r.Kind, v.State, v.Value, r.State, r.Value, v.Why)
					}
					replayed++
				}
			})
		}
	}
	if replayed == 0 {
		if os.Getenv("LOADCHECK_ROOT") != "" {
			t.Skip("the recordings are not mounted in the guest: the replay runs on the host")
		}
		t.Fatal("no recordings in testdata/probe: run testdata/probe/gen.sh")
	}
	t.Logf("%d records replayed", replayed)
}

func rec(kind string, params map[string]string, obs ...namedObs) probeRecord {
	return probeRecord{Key: kind, Kind: kind, Params: params, Obs: obs}
}

func no(name string, o probeObs) namedObs { return namedObs{Name: name, Obs: o} }

var (
	loaded   = probeObs{Loaded: true}
	rejected = func(e syscall.Errno) probeObs { return probeObs{Errno: e} }
	verified = func(e syscall.Errno, l string) probeObs { return probeObs{Errno: e, Log: l} }
)

// TestClassify checks the classifier against what the kernels are known to
// answer, hand-written: the recordings test it against what they did answer.
func TestClassify(t *testing.T) {
	const bpfName = "0: (85) call bpf_ringbuf_output#130\nunknown func bpf_ringbuf_output#130"
	cases := []struct {
		name string
		rec  probeRecord
		want kernel.State
	}{
		{"prog loads", rec(kindProg, nil, no("probe", loaded), no("control", loaded)), kernel.Present},
		{"prog verifier ran", rec(kindProg, nil,
			no("probe", verified(syscall.EINVAL, "Tracing programs must provide btf_id")), no("control", loaded)), kernel.Present},
		{"prog rejected early", rec(kindProg, nil, no("probe", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Absent},
		{"prog control rejected", rec(kindProg, nil, no("probe", rejected(syscall.EINVAL)), no("control", rejected(syscall.EINVAL))), kernel.Unknown},
		{"prog odd errno", rec(kindProg, nil, no("probe", rejected(syscall.ENOMEM)), no("control", loaded)), kernel.Unknown},
		{"timeout", rec(kindProg, nil, no("probe", probeObs{TimedOut: true}), no("control", loaded)), kernel.Unknown},

		{"attach on a missing type", rec(kindAttach, map[string]string{"typeAbsent": "1"}), kernel.Absent},
		{"attach switch ebadf", rec(kindAttach, map[string]string{"attach": "switch"}, no("attach", rejected(syscall.EBADF))), kernel.Present},
		{"attach switch einval", rec(kindAttach, map[string]string{"attach": "switch"}, no("attach", rejected(syscall.EINVAL))), kernel.Absent},
		{"attach no switch einval", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL))), kernel.Unknown},
		{"attach load strict", rec(kindAttach, nil, no("load", loaded), no("bogus", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Present},
		{"attach load refused", rec(kindAttach, nil, no("load", rejected(syscall.EINVAL)), no("bogus", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Absent},
		{"attach load lenient", rec(kindAttach, nil, no("load", loaded), no("bogus", loaded), no("control", loaded)), kernel.Unknown},
		{"attach disagree", rec(kindAttach, map[string]string{"attach": "switch"},
			no("attach", rejected(syscall.EBADF)), no("load", rejected(syscall.EINVAL)), no("bogus", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Unknown},

		// The attach types made for links: BPF_PROG_ATTACH says EINVAL and the
		// loads take any attach type, so BPF_LINK_CREATE decides.
		{"link ebadf", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("prog", loaded), no("link", rejected(syscall.EBADF))), kernel.Present},
		{"link efault", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("load", loaded), no("bogus", loaded), no("control", loaded), no("prog", loaded), no("link", rejected(syscall.EFAULT))), kernel.Present},
		{"link enoent", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("load", loaded), no("bogus", loaded), no("control", loaded), no("prog", loaded), no("link", rejected(syscall.ENOENT))), kernel.Present},
		{"link made", rec(kindAttach, nil, no("prog", loaded), no("link", loaded)), kernel.Present},
		{"link einval", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("load", loaded), no("bogus", loaded), no("control", loaded), no("prog", loaded), no("link", rejected(syscall.EINVAL))), kernel.Absent},
		{"link eopnotsupp", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("load", loaded), no("bogus", loaded), no("control", loaded), no("prog", loaded), no("link", rejected(syscall.EOPNOTSUPP))), kernel.Absent},
		{"link odd errno", rec(kindAttach, nil, no("prog", loaded), no("link", rejected(syscall.ENOMEM))), kernel.Unknown},
		{"link program rejected", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("prog", rejected(syscall.EINVAL))), kernel.Unknown},
		{"link disagrees with attach", rec(kindAttach, map[string]string{"attach": "switch"},
			no("attach", rejected(syscall.EBADF)), no("prog", loaded), no("link", rejected(syscall.EINVAL))), kernel.Unknown},
		{"link disagrees with load", rec(kindAttach, nil,
			no("load", loaded), no("bogus", rejected(syscall.EINVAL)), no("control", loaded), no("prog", loaded), no("link", rejected(syscall.EINVAL))), kernel.Unknown},

		{"xdp map entry", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("load", loaded), no("bogus", loaded), no("control", loaded),
			no("vmap", loaded), no("vmapctl", loaded), no("prog", loaded), no("vupdate", loaded)), kernel.Present},
		{"xdp map old value", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)), no("load", loaded), no("bogus", loaded), no("control", loaded),
			no("vmap", rejected(syscall.EINVAL)), no("vmapctl", loaded)), kernel.Absent},
		{"xdp map control refused", rec(kindAttach, nil,
			no("vmap", rejected(syscall.EINVAL)), no("vmapctl", rejected(syscall.EINVAL))), kernel.Unknown},
		{"xdp map odd errno", rec(kindAttach, nil,
			no("vmap", rejected(syscall.ENOMEM)), no("vmapctl", loaded)), kernel.Unknown},
		{"xdp map program rejected", rec(kindAttach, nil,
			no("vmap", loaded), no("vmapctl", loaded), no("prog", rejected(syscall.EINVAL))), kernel.Unknown},
		{"xdp map entry refused", rec(kindAttach, nil,
			no("vmap", loaded), no("vmapctl", loaded), no("prog", loaded), no("vupdate", rejected(syscall.EINVAL))), kernel.Unknown},
		{"xdp map entry not tried", rec(kindAttach, nil, no("vmap", loaded), no("vmapctl", loaded)), kernel.Unknown},

		{"struct_ops link flag", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)),
			no("linkflag", rejected(errnoNotSupp)), no("linkflagctl", rejected(errnoNotSupp))), kernel.Present},
		{"struct_ops no link flag", rec(kindAttach, nil, no("attach", rejected(syscall.EINVAL)),
			no("linkflag", rejected(syscall.EINVAL)), no("linkflagctl", rejected(errnoNotSupp))), kernel.Absent},
		{"struct_ops map refused", rec(kindAttach, nil,
			no("linkflag", rejected(syscall.EINVAL)), no("linkflagctl", rejected(syscall.EINVAL))), kernel.Unknown},
		{"struct_ops odd errno", rec(kindAttach, nil,
			no("linkflag", rejected(syscall.ENOMEM)), no("linkflagctl", rejected(errnoNotSupp))), kernel.Unknown},

		{"map created", rec(kindMap, nil, no("probe", loaded), no("control", loaded)), kernel.Present},
		{"map einval", rec(kindMap, nil, no("probe", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Absent},
		{"map e2big", rec(kindMap, nil, no("probe", rejected(syscall.E2BIG)), no("control", loaded)), kernel.Absent},
		{"map storage ebadf", rec(kindMap, map[string]string{"mode": "badfd"}, no("probe", rejected(syscall.EBADF)), no("control", loaded)), kernel.Present},
		{"map plain ebadf", rec(kindMap, nil, no("probe", rejected(syscall.EBADF)), no("control", loaded)), kernel.Unknown},
		{"map struct_ops", rec(kindMap, map[string]string{"mode": "structops"}, no("probe", rejected(errnoNotSupp)), no("control", loaded)), kernel.Present},
		{"map control refused", rec(kindMap, nil, no("probe", rejected(syscall.EINVAL)), no("control", rejected(syscall.EPERM))), kernel.Unknown},

		{"flag accepted", rec(kindMapFlag, nil, no("probe", loaded), no("control", loaded)), kernel.Present},
		{"flag refused", rec(kindMapFlag, nil, no("probe", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Absent},
		{"flag of an absent map", rec(kindMapFlag, map[string]string{"mode": "badfd", "gateAbsent": "1"},
			no("probe", rejected(syscall.EINVAL)), no("control", rejected(syscall.EINVAL))), kernel.Absent},
		{"obj get flag", rec(kindObjGet, nil, no("probe", rejected(syscall.EBADF)), no("control", rejected(syscall.ENOENT))), kernel.Present},
		{"obj get no flag", rec(kindObjGet, nil, no("probe", rejected(syscall.EINVAL)), no("control", rejected(syscall.ENOENT))), kernel.Absent},

		{"btf kind", rec(kindBTF, nil, no("probe", loaded), no("control", loaded)), kernel.Present},
		{"btf no kind", rec(kindBTF, nil, no("probe", rejected(syscall.EINVAL)), no("control", loaded)), kernel.Absent},
		{"btf bare kind refused", rec(kindBTF, map[string]string{"layout": "bare"},
			no("probe", verified(syscall.EINVAL, "magic: 0xeb9f\n[2] Invalid kind:21")), no("control", loaded)), kernel.Absent},
		{"btf bare kind over 4 bits", rec(kindBTF, map[string]string{"layout": "bare"},
			no("probe", verified(syscall.EINVAL, "[2] Invalid btf_info:14000000")), no("control", loaded)), kernel.Absent},
		{"btf bare kind flag refused", rec(kindBTF, map[string]string{"layout": "bare"},
			no("probe", verified(syscall.EINVAL, "[2] LOC_PARAM (anon) Invalid btf_info kind_flag")), no("control", loaded)), kernel.Unknown},
		{"btf bare kind shape refused", rec(kindBTF, map[string]string{"layout": "bare"},
			no("probe", verified(syscall.EINVAL, "[2] LOCSEC size == 0")), no("control", loaded)), kernel.Unknown},
		{"btf bare kind loads", rec(kindBTF, map[string]string{"layout": "bare"}, no("probe", loaded), no("control", loaded)), kernel.Present},
		{"btf nothing loads", rec(kindBTF, nil, no("probe", rejected(syscall.EINVAL)), no("control", rejected(syscall.EINVAL))), kernel.Unknown},

		{"isa loads", rec(kindISA, nil, no("probe", loaded), no("control", probeObs{})), kernel.Present},
		{"isa rejected", rec(kindISA, nil, no("probe", verified(syscall.EINVAL, "unknown opcode")), no("control", loaded)), kernel.Absent},
		{"isa control rejected", rec(kindISA, nil, no("probe", rejected(syscall.EINVAL)), no("control", rejected(syscall.EINVAL))), kernel.Unknown},
		{"isa blocked", rec(kindISA, map[string]string{"blocked": "JIT"}, no("probe", verified(syscall.EINVAL, "needs JIT")), no("control", loaded)), kernel.Unknown},
		{"isa present by log", rec(kindISA, map[string]string{"present": "kfunc"}, no("probe", verified(syscall.EACCES, "kfunc unknown")), no("control", loaded)), kernel.Present},
		{"isa map gated", rec(kindISA, map[string]string{"mapGated": "1"}, no("probe", verified(syscall.EINVAL, mapFailed+": invalid argument")), no("control", probeObs{})), kernel.Absent},

		{"limit small", rec(kindLimit, nil, no("ctl", loaded), no("plus1", rejected(syscall.E2BIG))), kernel.Absent},
		{"limit large", rec(kindLimit, nil, no("ctl", loaded), no("plus1", loaded), no("max", rejected(syscall.E2BIG))), kernel.Present},
		{"limit control", rec(kindLimit, nil, no("ctl", rejected(syscall.EINVAL)), no("plus1", rejected(syscall.E2BIG))), kernel.Unknown},

		{"helper loads", rec(kindHelper, nil, no("socket_filter", loaded)), kernel.Present},
		{"helper named", rec(kindHelper, nil, no("socket_filter", verified(syscall.EINVAL, bpfName))), kernel.Present},
		{"helper invalid", rec(kindHelper, nil, no("socket_filter", verified(syscall.EINVAL, "0: (85) call unknown#99999\ninvalid func unknown#99999"))), kernel.Absent},
		{"helper arguments", rec(kindHelper, nil, no("socket_filter", verified(syscall.EACCES, "0: (85) call bpf_x#1\nR1 type=ctx expected=fp"))), kernel.Present},
		{"helper no type reaches", rec(kindHelper, nil,
			no("socket_filter", verified(syscall.EINVAL, "0: (85) call unknown#999\nunknown func unknown#999")), no("xdp", rejected(syscall.EINVAL))), kernel.Unknown},
		{"helper type can call", rec(kindHelperTyp, nil, no("probe", verified(syscall.EACCES, "0: (85) call bpf_x#1\nR1 type=ctx expected=fp"))), kernel.Present},
		{"helper type cannot", rec(kindHelperTyp, nil, no("probe", verified(syscall.EINVAL, bpfName))), kernel.Absent},
		{"helper type never reached", rec(kindHelperTyp, nil, no("probe", rejected(syscall.EINVAL))), kernel.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if v := classify(c.rec); v.State != c.want {
				t.Errorf("%v (%s), want %v", v.State, v.Why, c.want)
			}
		})
	}
	if v := classify(probeRecord{Kind: "nonsense"}); v.State != kernel.Unknown {
		t.Errorf("unknown kind: %v", v.State)
	}
}

func TestClassifyLimitValue(t *testing.T) {
	small := classify(rec(kindLimit, nil, no("ctl", loaded), no("plus1", rejected(syscall.E2BIG))))
	large := classify(rec(kindLimit, nil, no("ctl", loaded), no("plus1", loaded), no("max", rejected(syscall.E2BIG))))
	if small.Value != smallProgram || large.Value != largeProgram {
		t.Errorf("values %d and %d", small.Value, large.Value)
	}
}

func TestLogTail(t *testing.T) {
	var lines []string
	for i := range 20 {
		lines = append(lines, strings.Repeat("x", 300)+string(rune('a'+i)))
	}
	tail := logTail(strings.Join(lines, "\n") + "\n\x00\x00")
	got := strings.Split(tail, "\n")
	if len(got) != tailLines {
		t.Fatalf("%d lines, want %d", len(got), tailLines)
	}
	for _, l := range got {
		if len(l) != tailBytes {
			t.Errorf("line of %d bytes, want %d", len(l), tailBytes)
		}
	}
	if logTail("") != "" || lastLine("a\n\nb\n") != "b" {
		t.Error("empty log or last line")
	}
}

// TestBTFBlobs checks the blobs that the BTF kind probes load for their
// shape: the sections add up, and every kind but the unknown one has one.
func TestBTFBlobs(t *testing.T) {
	for k := kernel.BTFInt; k <= kernel.BTFLocSec; k++ {
		blob, ok := btfKindBlob(k)
		if !ok {
			t.Errorf("%v: no blob", k)
			continue
		}
		hdrLen := int(le32(blob[4:]))
		typeLen, strOff, strLen := int(le32(blob[12:])), int(le32(blob[16:])), int(le32(blob[20:]))
		if hdrLen != 24 || hdrLen+strOff+strLen != len(blob) || strOff != typeLen {
			t.Errorf("%v: header %d, types %d, strings at %d for %d, blob %d", k, hdrLen, typeLen, strOff, strLen, len(blob))
		}
	}
	if _, ok := btfKindBlob(kernel.BTFUnknown); ok {
		t.Error("a blob for the unknown kind")
	}

	// A kind newer than the layouts gets a bare type: the integer and one
	// type header with the kind's number. The integer is 16 bytes, its
	// header and its encoding; the kind is the top byte of the next info.
	bare := btfBareKindBlob(kernel.BTFKind(23))
	if typeLen := int(le32(bare[12:])); typeLen != 16+12 || bare[24+16+7] != 23 {
		t.Errorf("bare blob: types %d, kind byte %d", typeLen, bare[24+16+7])
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
