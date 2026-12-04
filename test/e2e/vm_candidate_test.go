//go:build linux && integration

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
)

// TestLocalCandidateVMEnrollment exercises the installed binaries on independent
// Docker VMs. The CP VM must already have verified and installed the bundle.
var vmFixturePath = regexp.MustCompile(`^/tmp/cn-e2e-[A-Za-z0-9]+/nodes/vm-(workload-[12]|builder)$`)

func TestLocalCandidateVMEnrollment(t *testing.T) {
	workload := strings.Fields(os.Getenv("CN_TEST_VM_NODES"))
	builder := os.Getenv("CN_TEST_VM_BUILDER")
	if len(workload) == 0 && builder == "" {
		t.Skip("CN_TEST_VM_NODES or CN_TEST_VM_BUILDER is required")
	}
	sshKey := os.Getenv("CN_TEST_VM_SSH_KEY")
	knownHosts := os.Getenv("CN_TEST_VM_KNOWN_HOSTS")
	if (len(workload) != 0 && len(workload) != 2) || sshKey == "" || knownHosts == "" ||
		os.Getenv("CN_TEST_VM_BINARY_DIR") == "" || os.Getenv("CN_TEST_VM_GATEWAY") == "" {
		t.Fatal("two workload addresses when testing workload nodes, pinned SSH hosts and a verified candidate installation are required")
	}
	type vmNode struct{ address, name, role string }
	var nodes []vmNode
	for i, address := range workload {
		nodes = append(nodes, vmNode{address, fmt.Sprintf("vm-workload-%d", i+1), "workload"})
	}
	if builder != "" {
		nodes = append(nodes, vmNode{builder, "vm-builder", "builder"})
	}
	stack := startFullStack(t)
	for _, vm := range nodes {
		address, name, role := vm.address, vm.name, vm.role
		ip, err := netip.ParseAddr(address)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || ip.IsLoopback() {
			t.Fatalf("invalid private node IPv4 address %q", address)
		}
		server, target := stack.addServer(t, name, role)
		grant := stack.grantEnrollment(t, server, role)
		node := stack.layoutNode(t, name, testkit.DinDNode{}, stack.org, server, target, grant)
		remote := func(args ...string) *exec.Cmd {
			opts := []string{"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
				"-o", "UserKnownHostsFile=" + knownHosts, "-i", sshKey, "--", "ubuntu@" + address}
			return exec.CommandContext(t.Context(), "ssh", append(opts, args...)...)
		}
		// The generated directory has a fixed alphabet and is used as the
		// session path by both the installer and the remote agent.
		if !vmFixturePath.MatchString(node.dir) {
			t.Fatal("VM fixture requires an unquoted temporary path")
		}
		copyState := remote("umask 077; mkdir -p", node.dir, "&& tar -x -C", node.dir)
		var archive bytes.Buffer
		pack := exec.CommandContext(t.Context(), "tar", "-C", node.dir, "-cf", "-", "state", "session.json", "ca.pem")
		pack.Stdout = &archive
		require(t, pack.Run())
		copyState.Stdin = &archive
		require(t, copyState.Run())

		run := func(label string, input io.Reader, argv ...string) *agentProcess {
			return stack.startAgent(t, label, func(output io.Writer) (*os.Process, func() error, error) {
				cmd := remote(argv...)
				cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, output
				err := cmd.Start()
				return cmd.Process, cmd.Wait, err
			})
		}
		const agent = "/usr/local/bin/codename-agent"
		enrollment := run(name+" enrollment", bytes.NewReader(append(bytes.Clone(grant.token), '\n')),
			"env", node.sessionEnvironment()[0], agent, "enroll")
		enrollment.waitFor(t, "is waiting for approval")
		fingerprint := enrollment.fingerprint(t)
		node.approve(t, fingerprint)
		if code := enrollment.exit(t); code != 0 {
			t.Fatalf("%s enrollment exited %d: %s", name, code, enrollment.text())
		}
		runtime := map[string]any{"role": role, "runtime": "docker", "installationId": stack.installation.String(),
			"targetId": target.String(), "agentId": node.agent.String(), "dockerSocket": "/var/run/docker.sock"}
		env := []string{"env"}
		if role == "builder" {
			delete(runtime, "agentId")
			runtime["enrollmentFile"] = node.dir + "/session.json"
			runtime["builder"] = map[string]any{"dockerPath": "/usr/local/bin/docker", "artifactDir": node.dir + "/state",
				"egress": map[string]any{"dns": "1.1.1.1", "protected": []string{"127.0.0.0/8", "172.28.0.0/16", "10.0.2.0/24"}}}
		} else {
			env = append(env, node.sessionEnvironment()[0])
		}
		encoded, err := json.Marshal(runtime)
		require(t, err)
		env = append(env, "CODENAME_AGENT_RUNTIME_CONFIG_JSON='"+string(encoded)+"'", agent, "--gateway", "https://"+stack.gateway())
		node.session = run(name+" session", nil, env...)
		node.session.until(t, "the first signed node checkpoint", func() bool { return node.checkpoints(t) > 0 })
		engine, err := remote("sudo -n docker info --format '{{.Name}} {{.ID}} {{.ServerVersion}}'").Output()
		require(t, err)
		t.Logf("VM %s %s: server=%s target=%s agent=%s fingerprint=%s engine=%s",
			name, address, server, target, node.agent, fingerprint, bytes.TrimSpace(engine))
	}
	for _, role := range []string{"api", "worker", "gateway", "signer"} {
		ps := stack.docker("exec", stack.container(role), "/bin/sh", "-ec",
			`test "$(id -u)" -ne 0; test ! -S /var/run/docker.sock; id -u`)
		t.Logf("CP role %s %s", role, bytes.TrimSpace(ps))
	}
	if leaks := stack.leakedCanaries(t); len(leaks) != 0 {
		t.Errorf("credentials leaked: %v", leaks)
	}
}
