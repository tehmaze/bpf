//go:build docker

package policy

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// workloadEnv is what a workload script gets (see wlManifest).
type workloadEnv struct {
	mode     string
	builtin  string
	filtered bool
	ports    []string
	ssh      string
	exec     string
	reload   string
}

// sshAddress returns the published address of the manifest's SSH port, or "".
func sshAddress(m *wlManifest, ports []int, published []string) string {
	for i, p := range ports {
		if p == m.SSH && i < len(published) {
			return published[i]
		}
	}

	return ""
}

// buildWorkloadPrograms builds the manifest's Go programs for the container's
// architecture and returns the host paths, in the order of m.Build.
func buildWorkloadPrograms(t *testing.T, m *wlManifest, goarch string) []string {
	t.Helper()

	dir := t.TempDir()

	var out []string

	for i, b := range m.Build {
		bin := filepath.Join(dir, strconv.Itoa(i)+"-"+filepath.Base(b.Dst))

		// Build in the package directory, which may hold a module of its own.
		cmd := exec.Command("go", "build", "-o", bin, ".")
		cmd.Dir = b.Pkg
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, "GOWORK=off")

		if res, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", b.Pkg, err, res)
		}

		out = append(out, bin)
	}

	return out
}

// runScript runs the workload's script on the host.
func runScript(t *testing.T, m *wlManifest, env workloadEnv) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", filepath.Join(m.dir, m.Script))
	cmd.Env = append(os.Environ(),
		"WORKLOAD_MODE="+env.mode,
		"WORKLOAD_BUILTIN="+env.builtin,
		"WORKLOAD_FILTERED="+map[bool]string{false: "0", true: "1"}[env.filtered],
		"WORKLOAD_EXEC="+env.exec,
		"WORKLOAD_RELOAD="+env.reload,
	)

	if len(env.ports) > 0 {
		cmd.Env = append(cmd.Env, "WORKLOAD_HTTP="+env.ports[0])
	}

	if len(env.ports) > 1 {
		cmd.Env = append(cmd.Env, "WORKLOAD_HTTPS="+env.ports[1])
	}

	if env.ssh != "" {
		cmd.Env = append(cmd.Env, "WORKLOAD_SSH="+env.ssh)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("workload script: %v\n%s", err, out)
	}

	t.Logf("%s", strings.TrimSpace(string(out)))
}

// hostPort returns the 127.0.0.1:port a container port is published on.
func hostPort(t *testing.T, id string, port int) string {
	t.Helper()

	out := docker2(t, "port", id, strconv.Itoa(port)+"/tcp")

	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, ".") {
			return strings.TrimSpace(line)
		}
	}

	t.Fatalf("no published port for %d: %q", port, out)

	return ""
}

func workloads(t *testing.T) []*wlManifest {
	t.Helper()

	var out []*wlManifest

	for _, b := range Builtins() {
		m, err := loadWorkload(filepath.Join(workloadsDir, b))
		if err != nil {
			t.Fatal(err)
		}

		out = append(out, m)
	}

	return out
}

// TestDockerWorkloads runs each baseline's workload in a container, first
// without a filter (the control) and then under the whole compiled baseline
// as the Docker seccomp profile.
func TestDockerWorkloads(t *testing.T) {
	for _, m := range workloads(t) {
		if m.Docker == nil {
			continue
		}

		t.Run(m.Builtin, func(t *testing.T) {
			c := compileCase(t, "", m.Builtin, Target{})

			js, err := c.Docker()
			if err != nil {
				t.Fatal(err)
			}

			profile := filepath.Join(t.TempDir(), m.Builtin+".json")
			if err := os.WriteFile(profile, js, 0o644); err != nil {
				t.Fatal(err)
			}

			image := m.Docker.Image

			if m.Docker.Dockerfile != "" {
				// An image of the suite: build it, with the context in the
				// Dockerfile's directory.
				df := filepath.Join(m.dir, m.Docker.Dockerfile)
				image = "wl-" + m.Builtin
				docker2(t, "build", "-q", "-f", df, "-t", image, filepath.Dir(df))
			} else {
				// Pull first: docker run -d prints the pull progress before
				// the container ID, and the ID is read from its output.
				docker2(t, "pull", "--quiet", image)
			}

			built := buildWorkloadPrograms(t, m, dockerHostArch(t))

			for _, run := range []struct{ name, profile, seccomp string }{
				{"control", "unconfined", "0"},
				{"filtered", profile, "2"},
			} {
				t.Run(run.name, func(t *testing.T) {
					args := []string{"run", "-d", "--rm", "--security-opt", "seccomp=" + run.profile}

					for _, p := range m.Docker.Ports {
						args = append(args, "-p", "127.0.0.1::"+strconv.Itoa(p))
					}

					for _, d := range m.Docker.Tmpfs {
						args = append(args, "--tmpfs", d)
					}

					for _, f := range m.Files {
						abs, err := filepath.Abs(filepath.Join(m.dir, f.Src))
						if err != nil {
							t.Fatal(err)
						}

						args = append(args, "-v", abs+":"+f.Dst+":ro")
					}

					for _, c := range m.Docker.Caps {
						args = append(args, "--cap-add", c)
					}

					args = append(append(args, image), m.Docker.Command...)

					id := docker2(t, args...)
					t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })

					for i, b := range m.Build {
						docker2(t, "cp", built[i], id+":"+b.Dst)
					}

					// The kernel says whether the filter is in force: the
					// Seccomp line of the container's init.
					got := docker2(t, "exec", id, "grep", "^Seccomp:", "/proc/1/status")
					if want := "Seccomp:\t" + run.seccomp; got != want {
						t.Fatalf("/proc/1/status: %q, want %q", got, want)
					}

					var ports []string
					for _, p := range m.Docker.Ports {
						ports = append(ports, hostPort(t, id, p))
					}

					runScript(t, m, workloadEnv{
						mode:     "docker",
						builtin:  m.Builtin,
						filtered: run.seccomp == "2",
						ports:    ports,
						ssh:      sshAddress(m, m.Docker.Ports, ports),
						exec:     "docker exec " + id,
						reload:   "docker kill --signal " + m.Docker.Reload + " " + id,
					})

					if logs := docker2(t, "logs", id); strings.Contains(logs, "emerg") || strings.Contains(logs, "[alert]") {
						t.Errorf("the service logged an error:\n%s", logs)
					}
				})
			}
		})
	}
}

// unit returns the unit of the service on a distro of the package family.
func (s *wlSystemd) unit(family string) string {
	if u, ok := s.Units[family]; ok {
		return u
	}

	return s.Unit
}

// oracleRow is a row of the systemd oracle's releases.tsv.
type oracleRow struct {
	dir, family, base string
	release           int
}

func oracleRows(t *testing.T) map[string]oracleRow {
	t.Helper()

	f, err := os.Open("../testdata/systemd/oracle/releases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	rows := map[string]oracleRow{}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "#") {
			continue
		}

		fl := strings.Split(sc.Text(), "\t")
		if len(fl) < 4 {
			continue
		}

		rel, err := strconv.Atoi(fl[1])
		if err != nil {
			t.Fatal(err)
		}

		rows[fl[0]] = oracleRow{dir: fl[0], release: rel, family: fl[2], base: fl[3]}
	}

	return rows
}

// TestSystemdWorkloads runs each baseline's workload as a unit of the distro's
// own systemd, in a container booted as init like the oracle's gen.sh does
// (see seccomp/testdata/systemd/oracle): first without a drop-in as the
// control, then with the baseline compiled as a drop-in of the unit. The
// containers are privileged (systemd needs it to boot); the drop-in is an
// ordinary seccomp filter, and no eBPF program is loaded. Set
// WORKLOAD_SYSTEMD_ROWS to a space-separated list of rows to override the
// manifest's.
func TestSystemdWorkloads(t *testing.T) {
	rows := oracleRows(t)
	machine, goarch := "x86_64", dockerHostArch(t)

	if goarch == "arm64" {
		machine = "aarch64"
	}

	for _, m := range workloads(t) {
		if m.Systemd == nil {
			continue
		}

		names := m.Systemd.Rows
		if env := os.Getenv("WORKLOAD_SYSTEMD_ROWS"); env != "" {
			names = strings.Fields(env)
		}

		for _, name := range names {
			row, ok := rows[name]
			if !ok {
				t.Fatalf("no row %q in releases.tsv", name)
			}

			t.Run(m.Builtin+"/"+name, func(t *testing.T) {
				t.Parallel()

				runSystemdWorkload(t, m, row, machine, goarch)
			})
		}
	}
}

func runSystemdWorkload(t *testing.T, m *wlManifest, row oracleRow, machine, goarch string) {
	c := compileCase(t, "", m.Builtin, Target{Architectures: []string{machine}, Systemd: strconv.Itoa(row.release)})

	dropin, diags, err := c.Systemd(SystemdOptions{})
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("drop-in: %d bytes, %d diagnostics", len(dropin), len(diags))

	img := "sdo-" + row.dir
	docker2(t, "build", "-q", "-f", "../testdata/systemd/oracle/Dockerfile."+row.family, "--build-arg", "BASE="+row.base, "-t", img, "../testdata/systemd/oracle")

	args := []string{"run", "-d", "--rm", "--privileged", "--cgroupns=host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--tmpfs", "/run", "--tmpfs", "/run/lock"}

	for _, p := range m.Systemd.Ports {
		args = append(args, "-p", "127.0.0.1::"+strconv.Itoa(p))
	}

	id := docker2(t, append(args, img)...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })

	in := func(args ...string) string {
		t.Helper()

		return docker2(t, append([]string{"exec", id}, args...)...)
	}

	for range 60 {
		out, _ := exec.Command("docker", "exec", id, "systemctl", "is-system-running").Output()
		if s := strings.TrimSpace(string(out)); s == "running" || s == "degraded" {
			break
		}

		time.Sleep(time.Second)
	}

	switch row.family {
	case "apt":
		in("apt-get", "update", "-q")
		in(append([]string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", "--no-install-recommends"}, m.Systemd.Packages["apt"]...)...)
	case "dnf":
		in(append([]string{"dnf", "-y", "-q", "install"}, m.Systemd.Packages["dnf"]...)...)
	}

	unit := m.Systemd.unit(row.family)

	in("systemctl", "stop", unit)

	built := buildWorkloadPrograms(t, m, goarch)
	for i, b := range m.Build {
		docker2(t, "cp", built[i], id+":"+b.Dst)
	}

	for _, f := range m.Files {
		in("mkdir", "-p", filepath.Dir(f.Dst))
		docker2(t, "cp", filepath.Join(m.dir, f.Src), id+":"+f.Dst)
	}

	var ports []string
	for _, p := range m.Systemd.Ports {
		ports = append(ports, hostPort(t, id, p))
	}

	pidStatus := fmt.Sprintf("grep ^Seccomp: /proc/$(systemctl show -p MainPID --value %s)/status", unit)

	dropinFile := filepath.Join(t.TempDir(), "10-policy.conf")
	if err := os.WriteFile(dropinFile, dropin, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, run := range []struct{ name, seccomp string }{{"control", "0"}, {"filtered", "2"}} {
		t.Logf("%s: %s", row.dir, run.name)

		if run.name == "filtered" {
			in("mkdir", "-p", "/etc/systemd/system/"+unit+".d")
			docker2(t, "cp", dropinFile, id+":/etc/systemd/system/"+unit+".d/10-policy.conf")
		}

		// A run starts from empty logs, so a line of the control cannot pass
		// for one of the filtered run.
		for _, f := range m.Systemd.Reset {
			in("sh", "-c", ": > "+f)
		}

		in("systemctl", "daemon-reload")

		if out, err := exec.Command("docker", "exec", id, "systemctl", "restart", unit).CombinedOutput(); err != nil {
			journal, _ := exec.Command("docker", "exec", id, "journalctl", "-u", unit, "--no-pager", "-n", "15").CombinedOutput()
			t.Fatalf("%s: systemctl restart %s: %v\n%s\n%s", run.name, unit, err, out, journal)
		}

		if got, want := in("sh", "-c", pidStatus), "Seccomp:\t"+run.seccomp; got != want {
			t.Fatalf("%s: main process: %q, want %q", run.name, got, want)
		}

		runScript(t, m, workloadEnv{
			mode:     "systemd",
			builtin:  m.Builtin,
			filtered: run.seccomp == "2",
			ports:    ports,
			ssh:      sshAddress(m, m.Systemd.Ports, ports),
			exec:     "docker exec " + id,
			reload:   "docker exec " + id + " systemctl reload " + unit,
		})

		in("systemctl", "stop", unit)
	}
}
