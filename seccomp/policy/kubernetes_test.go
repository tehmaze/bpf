//go:build kubernetes

package policy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Kubernetes test needs Docker, which runs k3s in a privileged container,
// and the network, to pull the images. Run
//
//	make k8stests

const (
	k3sImage     = "rancher/k3s:v1.37.3-k3s1@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956"
	busyboxImage = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

	// k8sProfile is the profile's path under the kubelet's seccomp root,
	// which a pod names.
	k8sProfile = "profiles/internet-facing-daemon.json"
)

// k8sPod is a pod that sleeps, with the helper scall of the node at /scall.
// The verbs are the pod's name and its seccomp profile.
const k8sPod = `apiVersion: v1
kind: Pod
metadata:
  name: %s
spec:
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  securityContext:
    seccompProfile: %s
  containers:
    - name: app
      image: ` + busyboxImage + `
      command: [sleep, "3600"]
      volumeMounts:
        - name: scall
          mountPath: /scall
          readOnly: true
  volumes:
    - name: scall
      hostPath:
        path: /scall
        type: File
`

// k8sNode is a k3s cluster of one node in a container.
type k8sNode struct {
	ctx  context.Context
	name string
}

// docker runs docker with stdin and returns its combined output.
func (n k8sNode) docker(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)

	out, err := cmd.CombinedOutput()

	return strings.TrimSpace(string(out)), err
}

// must is docker, failing the test on an error.
func (n k8sNode) must(t *testing.T, stdin string, args ...string) string {
	t.Helper()

	out, err := n.docker(stdin, args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}

	return out
}

// kubectl runs the kubectl of the k3s image in the node.
func (n k8sNode) kubectl(stdin string, args ...string) (string, error) {
	return n.docker(stdin, append([]string{"exec", "-i", n.name, "kubectl"}, args...)...)
}

// waitFor repeats a kubectl command until it succeeds.
func (n k8sNode) waitFor(t *testing.T, limit time.Duration, args ...string) {
	t.Helper()

	start := time.Now()

	for {
		out, err := n.kubectl("", args...)
		if err == nil {
			t.Logf("kubectl %s: after %s", strings.Join(args, " "), time.Since(start).Round(time.Second))

			return
		}

		if time.Since(start) > limit || n.ctx.Err() != nil {
			t.Fatalf("kubectl %s: not within %s: %v\n%s", strings.Join(args, " "), limit, err, out)
		}

		time.Sleep(2 * time.Second)
	}
}

// diagnose logs the state of a cluster after a failure.
func (n k8sNode) diagnose(t *testing.T) {
	t.Helper()

	// The test's context may be what ran out.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	n.ctx = ctx

	for _, args := range [][]string{
		{"exec", n.name, "kubectl", "get", "nodes,pods", "-A", "-o", "wide"},
		{"exec", n.name, "kubectl", "describe", "pods"},
		{"logs", "--tail", "60", n.name},
	} {
		out, err := n.docker("", args...)
		t.Logf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// TestKubernetes installs the internet-facing-daemon baseline as a Localhost
// profile on a k3s node and compares a pod that names it with a pod on
// RuntimeDefault.
func TestKubernetes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	n := k8sNode{ctx: ctx, name: fmt.Sprintf("bpf-k8stest-%d", os.Getpid())}
	dir := t.TempDir()

	// The file a 64-bit cluster uses: bpf-seccomp compile -to oci
	// -arch x86_64,aarch64 -builtin internet-facing-daemon.
	f, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(Target{Architectures: []string{"x86_64", "aarch64"}})
	if err != nil {
		t.Fatal(err)
	}

	profile, err := c.OCI()
	if err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, profile, 0o644); err != nil {
		t.Fatal(err)
	}

	var goarch string

	switch arch := n.must(t, "", "info", "--format", "{{.Architecture}}"); arch {
	case "x86_64", "amd64":
		goarch = "amd64"
	case "aarch64", "arm64":
		goarch = "arm64"
	default:
		t.Fatalf("unsupported Docker host architecture %q", arch)
	}

	// scall has a module of its own (testdata/go.mod).
	scall := filepath.Join(dir, "scall")
	build := exec.CommandContext(ctx, "go", "build", "-o", scall, ".")
	build.Dir = filepath.Join("testdata", "scall")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, "GOWORK=off")

	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building scall: %v\n%s", err, out)
	}

	start := time.Now()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()

		// -v removes the anonymous volumes of the k3s image too.
		if out, err := exec.CommandContext(ctx, "docker", "rm", "-f", "-v", n.name).CombinedOutput(); err != nil {
			t.Errorf("removing %s: %v\n%s", n.name, err, out)
		}
	})

	// The eviction thresholds are lowered so that a nearly full disk of the
	// host does not taint the node.
	n.must(t, "", "run", "-d", "--name", n.name, "--privileged",
		"--tmpfs", "/run", "--tmpfs", "/var/run", k3sImage, "server",
		"--disable=coredns,local-storage,metrics-server,servicelb,traefik",
		"--disable-network-policy",
		"--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%")

	t.Cleanup(func() {
		if t.Failed() {
			n.diagnose(t)
		}
	})

	n.waitFor(t, 3*time.Minute, "wait", "--for=condition=Ready", "node", "--all", "--timeout=5s")
	n.waitFor(t, time.Minute, "get", "serviceaccount", "default")

	n.must(t, "", "exec", n.name, "mkdir", "-p", "/var/lib/kubelet/seccomp/profiles")
	n.must(t, "", "cp", profilePath, n.name+":/var/lib/kubelet/seccomp/"+k8sProfile)
	n.must(t, "", "cp", scall, n.name+":/scall")

	pods := map[string]string{
		"localhost": "{type: Localhost, localhostProfile: " + k8sProfile + "}",
		"control":   "{type: RuntimeDefault}",
	}

	for name, sp := range pods {
		if out, err := n.kubectl(fmt.Sprintf(k8sPod, name, sp), "apply", "-f", "-"); err != nil {
			t.Fatalf("apply %s: %v\n%s", name, err, out)
		}
	}

	if out, err := n.kubectl("", "wait", "--for=condition=Ready", "pod", "--all", "--timeout=4m"); err != nil {
		t.Fatalf("pods: %v\n%s", err, out)
	}

	t.Logf("cluster and pods ready after %s", time.Since(start).Round(time.Second))

	for name := range pods {
		out, err := n.kubectl("", "exec", name, "--", "grep", "Seccomp", "/proc/self/status")
		if err != nil {
			t.Fatalf("%s: status: %v\n%s", name, err, out)
		}

		got := map[string]string{}

		for line := range strings.Lines(out) {
			key, value, _ := strings.Cut(line, ":")
			got[key] = strings.TrimSpace(value)
		}

		if got["Seccomp"] != "2" || got["Seccomp_filters"] != "1" {
			t.Errorf("%s: status:\n%s\nwant Seccomp 2 and Seccomp_filters 1", name, out)
		}
	}

	// A socket type of 0xffff has unknown flag bits, so the kernel returns
	// EINVAL before it looks at the family: no socket is made. The baseline
	// denies AF_PACKET (17) with EAFNOSUPPORT and allows AF_UNIX (1), and
	// RuntimeDefault allows both.
	for _, tc := range []struct {
		pod    string
		family string
		want   string
	}{
		{"localhost", "17", "socket: EAFNOSUPPORT"},
		{"control", "17", "socket: EINVAL"},
		{"localhost", "1", "socket: EINVAL"},
	} {
		// scall exits with 1 for an errno, and kubectl exec with it.
		out, _ := n.kubectl("", "exec", tc.pod, "--", "/scall", "socket", tc.family, "0xffff", "0")
		if !strings.HasPrefix(out, tc.want+" ") {
			t.Errorf("%s: socket family %s: %q, want %s", tc.pod, tc.family, out, tc.want)
		}
	}
}
