//go:build integration

// Package agentupgrade runs the release-built agent's own `codename-agent upgrade` on a disposable systemd host against
// a run-scoped experimental TUF repository and Sigstore (rulings/agent-upgrade-keyless-cell.md).
package agentupgrade

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// The test binary doubles as the two host programs the journey needs, chosen by the name it runs under: the node
// operator's health executable (deploy/systemd/README.md: the agent host's own `health`) and the release mirror.
const (
	healthProgram = "codename-agent-health"
	mirrorProgram = "codename-lab-mirror"
	mirrorAddress = "11.84.20.7"
	mirrorHost    = "tuf.codename-lab.test"
	mirrorLog     = "/var/log/codename-lab-mirror.log"
	agentBinary   = "/usr/local/bin/codename-agent"
	agentUnit     = "codename-agent.service"
)

func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case healthProgram:
		os.Exit(health())
	case mirrorProgram:
		os.Exit(mirror())
	}
	os.Exit(m.Run())
}

// health passes when the agent unit is active and its main process runs the installed binary.
func health() int {
	var last string
	for range 40 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := execargv.AgentUpgradeFixtureUnit(ctx, agentUnit)
		cancel()
		fields := map[string]string{}
		for line := range strings.Lines(string(out)) {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			fields[key] = value
		}
		pid, _ := strconv.Atoi(fields["MainPID"])
		if err == nil && fields["ActiveState"] == "active" && pid > 0 {
			running, runErr := os.ReadFile(fmt.Sprintf("/proc/%d/exe", pid))
			installed, installErr := os.ReadFile(agentBinary)
			if runErr == nil && installErr == nil && sha256.Sum256(running) == sha256.Sum256(installed) {
				return 0
			}
			last = fmt.Sprintf("process %d does not run the installed binary (%v, %v)", pid, runErr, installErr)
		} else {
			last = fmt.Sprintf("unit %s state %q pid %q (%v)", agentUnit, fields["ActiveState"], fields["MainPID"], err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, last)
	return 1
}

// mirror serves /srv/release under /release over HTTPS on the public-range address that exists only in the host's network namespace
// and logs every request path.
func mirror() int {
	output, err := os.OpenFile(mirrorLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return 1
	}
	logger := log.New(output, "", 0)
	files := http.StripPrefix("/release", http.FileServer(http.Dir("/srv/release")))
	server := &http.Server{
		Addr: mirrorAddress + ":443", ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			logger.Printf("%s %s", r.Method, r.URL.Path)
			files.ServeHTTP(w, r)
		}),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	logger.Print("listening")
	if err := server.ListenAndServeTLS("/etc/codename-lab/mirror.crt", "/etc/codename-lab/mirror.key"); err != nil {
		logger.Print(err)
	}
	return 1
}

// host is one disposable systemd container. Nothing on the machine that runs the test changes: the address, the name,
// the TLS authority and the agent configuration exist only inside the container.
type host struct {
	t    *testing.T
	name string
}

// docker runs docker through the journey's approved fixture argv (execargv) and returns its output and exit code. The
// context outlives the test's own, so that cleanups still remove the host.
func docker(t *testing.T, stdin []byte, args ...string) (string, int) {
	t.Helper()
	out, code, err := execargv.RunAgentUpgradeFixtureDocker(context.WithoutCancel(t.Context()), stdin, args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out), code
}

func mustDocker(t *testing.T, stdin []byte, args ...string) string {
	t.Helper()
	out, code := docker(t, stdin, args...)
	if code != 0 {
		t.Fatalf("docker %s exited %d\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

func startHost(t *testing.T, image, name, mirrorRoot string) *host {
	t.Helper()
	_, _ = docker(t, nil, "rm", "-f", "-v", name)
	mustDocker(t, nil, "run", "-d", "--name", name, "--label", "codename.lab=agent-upgrade", "--hostname", "agent-host",
		"-e", "container=docker", "--cgroupns=private", "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "SYS_PTRACE",
		"--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined", "--tmpfs", "/run", "--tmpfs", "/run/lock",
		"--add-host", mirrorHost+":"+mirrorAddress, "-v", mirrorRoot+":/srv/release:ro",
		"--entrypoint", "/bin/sh", image, "-c", "mount -o remount,rw /sys/fs/cgroup && exec /sbin/init")
	h := &host{t: t, name: name}
	t.Cleanup(func() { _, _ = docker(t, nil, "rm", "-f", "-v", name) })
	deadline := time.Now().Add(60 * time.Second)
	for {
		state, _ := docker(t, nil, "exec", name, "systemctl", "is-system-running")
		if s := strings.TrimSpace(state); s == "running" || s == "degraded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("systemd did not start in %s: %s", name, state)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return h
}

func (h *host) run(args ...string) (string, int) {
	h.t.Helper()
	return docker(h.t, nil, append([]string{"exec", h.name}, args...)...)
}

func (h *host) must(args ...string) string {
	h.t.Helper()
	out, code := h.run(args...)
	if code != 0 {
		h.t.Fatalf("%v exited %d: %s", args, code, out)
	}
	return out
}

// write places a root-owned file with mode through the container, so that the product's owner and mode checks see a
// file of the host's root.
func (h *host) write(name string, mode os.FileMode, data []byte) {
	h.t.Helper()
	script := fmt.Sprintf("umask 077; mkdir -p %q && cat > %q.new && chmod %o %q.new && mv -f %q.new %q",
		filepath.Dir(name), name, mode.Perm(), name, name, name)
	mustDocker(h.t, data, "exec", "-i", h.name, "/bin/sh", "-c", script)
}

func (h *host) install(source, name string) {
	h.t.Helper()
	raw, err := os.ReadFile(source)
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(name, 0o755, raw)
}

func (h *host) read(name string) string {
	h.t.Helper()
	out, code := h.run("cat", name)
	if code != 0 {
		return ""
	}
	return out
}
