package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

func compileFile(t *testing.T, path string, target Target) *Compiled {
	t.Helper()

	f, err := ParseFile(path, ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(target)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// layerPoints are the argument vectors to compare a stacked policy with its
// layers on for one call: zero, all ones, and both sides of the edge of
// every condition of every part on the call, one argument at a time.
func layerPoints(call string, ps ...*seccomp.Policy) [][6]uint64 {
	out := [][6]uint64{{}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}}

	for _, p := range ps {
		for _, r := range p.Rules {
			if r.Syscall != call {
				continue
			}

			for _, c := range r.Conds {
				vals := []uint64{c.Value - 1, c.Value, c.Value + 1, c.Value | 1<<32, c.Value | 0xffffffff00000000}
				if c.Op == seccomp.OpMaskedEqual {
					vals = []uint64{c.ValueTwo, c.ValueTwo ^ c.Value, c.Value, ^c.Value}
				}

				for _, v := range vals {
					var a [6]uint64
					a[c.Arg] = v
					out = append(out, a)
				}
			}
		}
	}

	return out
}

// checkStacked is oracle 5 at the level of the language: on every call
// number of every target architecture and on the boundary values of every
// condition, the compiled policy gives the verdict of the layers and the
// document installed as separate filters, and so do the OCI or Docker JSON
// read back.
func checkStacked(t *testing.T, c *Compiled) {
	t.Helper()

	if len(c.parts) != len(c.Layers)+1 {
		t.Fatalf("%d parts for %d layers", len(c.parts), len(c.Layers))
	}

	js, err := c.Docker()
	if err != nil {
		t.Fatal(err)
	}

	checked := 0

	for _, a := range c.Arches {
		back, err := seccomp.ParseDocker(js, seccomp.DockerOptions{Arch: a})
		if err != nil {
			t.Fatalf("ParseDocker for %v: %v", a, err)
		}

		for k, nr := range numbers(a) {
			name, named := a.SyscallName(nr &^ seccomp.X32SyscallBit)
			if !named && k%97 != 0 {
				continue // no rule can name it: every part gives its default
			}

			pts := [][6]uint64{{}}

			// The multiplexers of i386 carry the calls in their first
			// argument.
			if a == seccomp.ArchI386 && (nr == 102 || nr == 117) {
				pts = nil
				for call := range uint64(26) {
					pts = append(pts, [6]uint64{call})
				}
			} else if named {
				pts = layerPoints(name, append(slices.Clone(c.parts), c.Policy)...)
			}

			for _, args := range pts {
				d := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: args}

				verdicts := make([]seccomp.Action, len(c.parts))
				for j, p := range c.parts {
					verdicts[j] = p.Evaluate(a, d)
				}

				want := seccomp.CombineVerdicts(verdicts...)
				checked++

				if got := c.Policy.Evaluate(a, d); got != want {
					t.Fatalf("%v nr %d args %#x: stacked %v, layers %v (%v)", a, nr, args, got, want, verdicts)
				}

				if got := back.Evaluate(a, d); got != want {
					t.Fatalf("%v nr %d args %#x: Docker JSON %v, layers %v", a, nr, args, got, want)
				}
			}
		}
	}

	t.Logf("%d calls and argument vectors", checked)
}

func TestLayersEchoServer(t *testing.T) {
	c := compileFile(t, "testdata/examples/echo-server.yaml", Target{})

	if len(c.Layers) != 1 || c.Layers[0].Name != "builtin:internet-facing-daemon" {
		t.Fatalf("layers %+v", c.Layers)
	}

	if want := []string{"add_key", "keyctl", "request_key"}; !slices.Equal(c.Layers[0].Dropped, want) {
		t.Errorf("dropped %v, want %v", c.Layers[0].Dropped, want)
	}

	checkStacked(t, c)

	verdict := func(call string, args ...uint64) seccomp.Action {
		nr, ok := seccomp.ArchX86_64.Syscall(call)
		if !ok {
			t.Fatalf("no %s", call)
		}

		d := &seccomp.Data{NR: nr}
		copy(d.Args[:], args)

		return c.Policy.Evaluate(seccomp.ArchX86_64, d)
	}

	for _, tc := range []struct {
		call string
		args []uint64
		want seccomp.Action
	}{
		{"read", nil, seccomp.ActAllow},
		{"keyctl", nil, seccomp.ActAllow},                    // dropped from the baseline, allowed here
		{"request_key", nil, seccomp.ActErrno(1)},            // dropped from the baseline, not allowed here
		{"io_uring_setup", nil, seccomp.ActErrno(1)},         // allowed here, the baseline wins
		{"ptrace", nil, seccomp.ActErrno(1)},                 // both deny
		{"socket", []uint64{2}, seccomp.ActAllow},            // AF_INET
		{"socket", []uint64{17}, seccomp.ActErrno(97)},       // AF_PACKET: the baseline's EAFNOSUPPORT
		{"clone", []uint64{0x10000000}, seccomp.ActErrno(1)}, // CLONE_NEWUSER
		{"clone3", nil, seccomp.ActErrno(38)},                // the baseline's ENOSYS
		{"mount", nil, seccomp.ActErrno(1)},
	} {
		if got := verdict(tc.call, tc.args...); got != tc.want {
			t.Errorf("%s%#x = %v, want %v", tc.call, tc.args, got, tc.want)
		}
	}

	src := map[string]Source{}

	for i, r := range c.Policy.Rules {
		src[r.Syscall+" "+r.Action.String()] = c.Sources[i]
	}

	if s := src["clone3 ERRNO(38)"]; s.Layer != "builtin:internet-facing-daemon" || s.Rule != "clone3-fallback" {
		t.Errorf("clone3 comes from %+v", s)
	}

	if s := src["keyctl ALLOW"]; s.Layer != "" || s.Rule != "secrets" {
		t.Errorf("keyctl comes from %+v", s)
	}

	progs, err := c.CompileLayers()
	if err != nil || len(progs) != 2 {
		t.Fatalf("CompileLayers: %d programs, %v", len(progs), err)
	}
}

// TestLayersNested follows the drop of a middle layer down to the layer it
// extends, and the errno of the newest layer between equal classes.
func TestLayersNested(t *testing.T) {
	c := compileFile(t, "testdata/layers/top.yaml", Target{Architectures: []string{"x86_64", "aarch64"}})

	var names []string
	for _, l := range c.Layers {
		names = append(names, filepath.Base(l.Name)+":"+strings.Join(l.Dropped, ","))
	}

	if want := []string{"base.yaml:keyctl,ptrace", "mid.yaml:keyctl"}; !slices.Equal(names, want) {
		t.Errorf("layers %v, want %v", names, want)
	}

	checkStacked(t, c)

	for _, tc := range []struct {
		call string
		want seccomp.Action
	}{
		{"ptrace", seccomp.ActAllow},              // dropped by mid from base
		{"process_vm_readv", seccomp.ActErrno(1)}, // base
		{"keyctl", seccomp.ActAllow},              // dropped by top from mid
		{"mount", seccomp.ActErrno(16)},           // EBUSY of top, the newest, over EPERM of base
		{"init_module", seccomp.ActKillProcess},
	} {
		nr, _ := seccomp.ArchAARCH64.Syscall(tc.call)
		if got := c.Policy.Evaluate(seccomp.ArchAARCH64, &seccomp.Data{NR: nr}); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.call, got, tc.want)
		}
	}

	progs, err := c.CompileLayers()
	if err != nil || len(progs) != 3 {
		t.Fatalf("CompileLayers: %d programs, %v", len(progs), err)
	}

	// The digest of a layer does not depend on its drops, the target or
	// comments; it changes with what the layer does.
	d1, err := documentDigest(mustDoc(t, "testdata/layers/base.yaml"), "x")
	if err != nil {
		t.Fatal(err)
	}

	if c.Layers[0].Digest != d1 {
		t.Errorf("digest of base %s in the stack, %s alone", c.Layers[0].Digest, d1)
	}

	other := mustParse(t, strings.Replace(readFile(t, "testdata/layers/base.yaml"), "# The bottom", "# Another comment.\n# The bottom", 1))
	if d, _ := documentDigest(other, "x"); d != d1 {
		t.Errorf("a comment changes the digest: %s, %s", d, d1)
	}

	changed := mustParse(t, strings.Replace(readFile(t, "testdata/layers/base.yaml"), "[mount]", "[mount, umount2]", 1))
	if d, _ := documentDigest(changed, "x"); d == d1 {
		t.Error("a new rule does not change the digest")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func mustDoc(t *testing.T, path string) *Document {
	t.Helper()

	f, err := ParseFile(path, ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

func mustParse(t *testing.T, src string) *Document {
	t.Helper()

	f, err := Parse([]byte(src), ParseOptions{Filename: "testdata/layers/inline.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

const layerHead = "apiVersion: seccomp.tehmaze.github.io/v1alpha1\nkind: SeccompPolicy\nmetadata:\n  name: t\nspec:\n"

// TestLayersDigestPin compiles with the right pin and fails with a wrong one.
func TestLayersDigestPin(t *testing.T) {
	b, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	digest, err := documentDigest(b.Documents[0], BuiltinPrefix+"internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	ok := mustParse(t, layerHead+"  defaultAction: Allow\n  extends:\n    - builtin: internet-facing-daemon\n      digest: "+digest+"\n")
	if _, err := ok.Compile(Target{}); err != nil {
		t.Fatalf("right pin: %v", err)
	}

	bad := mustParse(t, layerHead+"  defaultAction: Allow\n  extends:\n    - builtin: internet-facing-daemon\n      digest: sha256:"+strings.Repeat("ab", 32)+"\n")

	_, err = bad.Compile(Target{})

	var ds Diagnostics
	if !errors.As(err, &ds) || len(ds) != 1 || ds[0].Code != CodeDigest {
		t.Fatalf("wrong pin: %v", err)
	}
}

// TestLayersOverride checks that a target override applies to every layer,
// also one that sets architectures of its own.
func TestLayersOverride(t *testing.T) {
	doc := mustParse(t, layerHead+"  defaultAction: Allow\n  extends:\n    - path: arches.yaml\n")

	if ds := doc.Validate(Target{}); ds.Errors()[0].Code != CodeLayerArches {
		t.Fatalf("no architecture error: %v", ds)
	}

	c, err := doc.Compile(Target{Architectures: []string{"aarch64"}})
	if err != nil {
		t.Fatal(err)
	}

	nr, _ := seccomp.ArchAARCH64.Syscall("ptrace")
	if got := c.Policy.Evaluate(seccomp.ArchAARCH64, &seccomp.Data{NR: nr}); got != seccomp.ActErrno(1) {
		t.Errorf("ptrace = %v", got)
	}
}

// TestLayersBuiltinPath refuses a path layer under a built-in policy, and
// reads the layers of a document parsed without a file name relative to the
// working directory.
func TestLayersBuiltinPath(t *testing.T) {
	f, err := Parse([]byte(layerHead+"  defaultAction: Allow\n  extends:\n    - path: x.yaml\n"), ParseOptions{Filename: BuiltinPrefix + "x"})
	if err != nil {
		t.Fatal(err)
	}

	if ds := f.Validate(Target{}); len(ds) != 1 || ds[0].Code != CodeExtends {
		t.Errorf("path under a builtin: %v", ds)
	}

	f, err = Parse([]byte(layerHead+"  defaultAction: Allow\n  extends:\n    - path: testdata/layers/base.yaml\n"), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if ds := f.Validate(Target{}); len(ds) != 0 {
		t.Errorf("relative to the working directory: %v", ds)
	}
}

// TestLayersSystemd writes a drop-in for a stacked policy: the allow list of
// the document with the deny list of the baseline intersected in one
// SystemCallFilter=, and the argument rules of the baseline as the
// directives of systemd. The fold of the drop-in plus the models of the
// directives gives the verdicts of the stack (the encoder checks it).
func TestLayersSystemd(t *testing.T) {
	c := compileFile(t, "testdata/examples/echo-server.yaml", Target{Architectures: []string{"x86_64"}})

	out, infos, err := c.Systemd(SystemdOptions{Release: 257})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"# Layer builtin:internet-facing-daemon (policy internet-facing-daemon) sha256:",
		"dropped: add_key keyctl request_key",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"RestrictNamespaces=yes",
		"LockPersonality=yes",
		"SystemCallErrorNumber=EPERM",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("drop-in lacks %q:\n%s", want, out)
		}
	}

	if strings.Contains(string(out), " io_uring_setup") && !strings.Contains(string(out), "~") {
		t.Error("io_uring_setup is allowed")
	}

	directives := 0

	for _, d := range infos {
		if d.Code == CodeSystemdDirective {
			directives++

			if !strings.HasPrefix(d.Pos.File, BuiltinPrefix) {
				t.Errorf("directive info at %v, want the baseline", d.Pos)
			}
		}
	}

	if directives != 3 {
		t.Errorf("%d directive infos, want 3: %v", directives, infos)
	}

	// Two layers with the same directive cannot share one drop-in.
	twice := mustParse(t, layerHead+"  defaultAction: Allow\n  extends:\n    - builtin: internet-facing-daemon\n  rules:\n"+
		"    - syscalls: [personality]\n      matchArgs:\n        - {index: 0, operator: NotEqual, values: [PER_LINUX], width: 64}\n      action: Errno\n      argError: EPERM\n")

	tc, err := twice.Compile(Target{Architectures: []string{"x86_64"}})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := tc.Systemd(SystemdOptions{Release: 257}); !errors.Is(err, seccomp.ErrNotRepresentable) || DiagnosticsOf(err)[0].Code != CodeSystemdUnrepresentable {
		t.Errorf("two LockPersonality=: %v", err)
	}
}

// TestManifest checks the manifest of a stacked policy and its golden.
func TestManifest(t *testing.T) {
	c := compileFile(t, "testdata/examples/echo-server.yaml", Target{Architectures: []string{"x86_64", "aarch64"}})

	m := c.Manifest()
	m.Compiler = "github.com/tehmaze/bpf (test)"

	got, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	got = append(got, '\n')

	golden := "testdata/examples/echo-server.manifest.json"

	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if want := readFile(t, golden); string(got) != want {
		t.Errorf("manifest differs from %s; run go test -update", golden)
	}

	if !slices.Contains(m.Syscalls["x86_64"]["conditional"], "socket") || !slices.Contains(m.Syscalls["aarch64"]["ALLOW"], "keyctl") {
		t.Errorf("syscalls %v", m.Syscalls["x86_64"])
	}

	if libraryVersion() == "" {
		t.Error("no library version")
	}
}

// TestLayersDigestAlgorithms checks pins with other algorithms and lists of
// pins: every digest of a known algorithm must match, an unknown algorithm
// is a warning next to a known one and an error alone.
func TestLayersDigestAlgorithms(t *testing.T) {
	b, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	name := BuiltinPrefix + "internet-facing-daemon"
	digest := map[string]string{}

	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		if digest[alg], err = layerDigest(b.Documents[0], name, alg); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := layerDigest(b.Documents[0], name, "md5"); err == nil {
		t.Error("md5: no error")
	}

	wrong := "sha512:" + strings.Repeat("cd", 64)
	future := "sha3-256:" + strings.Repeat("ef", 32)

	for _, tc := range []struct {
		name, digest string
		errs         []string // codes of the errors, in order
		warns        int
	}{
		{"sha512 string", digest["sha512"], nil, 0},
		{"sha384 string", digest["sha384"], nil, 0},
		{"list of one", "[" + digest["sha256"] + "]", nil, 0},
		{"upgrade list", "[" + digest["sha256"] + ", " + digest["sha512"] + "]", nil, 0},
		{"unknown next to known", "[" + future + ", " + digest["sha256"] + "]", nil, 1},
		{"unknown alone", future, []string{CodeDigest}, 1},
		{"one of two wrong", "[" + digest["sha256"] + ", " + wrong + "]", []string{CodeDigest}, 0},
		{"two of one algorithm", "[" + digest["sha256"] + ", " + digest["sha256"] + "]", []string{CodeDigest}, 0},
		{"wrong length", "sha512:" + strings.Repeat("ab", 32), []string{CodeDigest}, 0},
		{"no algorithm", strings.Repeat("ab", 32), []string{CodeDigest}, 0},
		{"upper case", "SHA256:" + strings.Repeat("AB", 32), []string{CodeDigest}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := mustParse(t, layerHead+"  defaultAction: Allow\n  extends:\n    - builtin: internet-facing-daemon\n      digest: "+tc.digest+"\n")
			ds := doc.Validate(Target{})

			var errs []string
			for _, d := range ds.Errors() {
				errs = append(errs, d.Code)
			}

			warns := 0
			for _, d := range ds {
				if d.Code == CodeDigestAlgorithm {
					warns++
				}
			}

			if !slices.Equal(errs, tc.errs) || warns != tc.warns {
				t.Errorf("errors %v and %d SP2033 warnings, want %v and %d: %v", errs, warns, tc.errs, tc.warns, ds)
			}
		})
	}
}
