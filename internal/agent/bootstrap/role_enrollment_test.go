package bootstrap

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// TestShippedEnrollmentEnrollsBuilderAndEdgeAgents ends the dead end of the dedicated builder and the
// edge (R6, D-028): the shipped enrollment command asks for exactly the server role that the node's
// configuration names, installs the identity that the approval issued, and keeps in the node's
// enrollment state the sealing key that the enrollment registered (D-069). A role that no agent runs is
// refused before the CP is asked.
func TestShippedEnrollmentEnrollsBuilderAndEdgeAgents(t *testing.T) {
	for _, role := range []struct {
		name string
		wire agentwire.AgentRole
	}{{"builder", agentwire.BuilderRole}, {"edge", agentwire.EdgeRole}} {
		t.Run(role.name, func(t *testing.T) {
			f := enrollRole(t, role.name, role.wire)
			f.assertIssued()
			f.assertNoSecret()
			seal, err := ecdh.X25519().NewPrivateKey(f.state().SealingKey)
			if err != nil || work.Digest(sha256.Sum256(seal.PublicKey().Bytes())) != f.authority.delivery || f.fields()["Role"] != role.name {
				t.Fatalf("the enrolled %s keeps no registered sealing key: %v", role.name, err)
			}
		})
	}
	f := newEnrollFixture(t)
	fields := f.fields()
	fields["Role"] = "operator"
	f.configure(fields)
	if err := f.run(t.Context(), f.token()); !errors.Is(err, errcode.AGENT001) || f.served() != 0 {
		t.Fatalf("a node of no agent role enrolled: %v", err)
	}
}

// TestEnrolledBuilderAndEdgeStartFromTheirEnrollmentState starts the builder and the edge that the
// shipped command enrolled the way their services do (R6, D-069): the registration names the file that
// the enrollment completed and no sealing key file, and each node binds its session to the enrolled
// identity and opens the build material or tunnel tokens that the CP seals to the key its enrollment
// registered, which only its enrollment state holds. A registration that also names a key file is refused.
func TestEnrolledBuilderAndEdgeStartFromTheirEnrollmentState(t *testing.T) {
	t.Setenv(sessionConfigEnv, "")
	t.Setenv(edgeSessionConfigEnv, "")
	agent := enrollID(enrollRequest)
	for _, role := range []struct {
		name string
		wire agentwire.AgentRole
		want workcodec.AgentRole
	}{{"builder", agentwire.BuilderRole, workcodec.BuilderRole}, {"edge", agentwire.EdgeRole, workcodec.EdgeRole}} {
		t.Run(role.name, func(t *testing.T) {
			skipRootEdge(t, role.name)
			f := enrollRole(t, role.name, role.wire)
			t.Setenv(runtimeConfigEnv, registration(t, enrolledRegistration(t, role.name, f.path("session.json"))))
			components := startRuntime(t)
			hello := components.session.runner.Identity
			if hello.GetAgentId() != agent.String() || hello.GetEnrollmentGeneration() != 1 || !slices.Equal(hello.GetRoles(), []workcodec.AgentRole{role.want}) {
				t.Fatalf("the enrolled %s speaks as %v", role.name, hello)
			}
			requireSealingKey(t, role.name, components.session, agent, f.state().SealingKey)

			provisioned := enrolledRegistration(t, role.name, f.path("session.json"))
			section := provisioned[role.name].(map[string]any)
			if role.name == "edge" {
				section = section["connector"].(map[string]any)
			}
			section["sealingKeyFile"] = f.path("sealing.key")
			t.Setenv(runtimeConfigEnv, registration(t, provisioned))
			if _, err := openConfiguredRuntime(t.Context()); !errors.Is(err, errcode.AGENT001) {
				t.Fatalf("an enrolled %s started with a sealing key file of its registration: %v", role.name, err)
			}
		})
	}
}

// TestServiceEnrollsBuilderAndEdgeFromATemplate follows the install path of a service whose user exists
// only while it runs, as the dedicated builder's (R6): the shipped command copies the public template into
// the private state directory of the service, completes the enrollment there, and the service starts from
// the completed file. A workload template is refused; that agent runs from its own session configuration.
func TestServiceEnrollsBuilderAndEdgeFromATemplate(t *testing.T) {
	t.Setenv(edgeSessionConfigEnv, "")
	agent := enrollID(enrollRequest)
	for _, role := range []struct {
		name string
		wire agentwire.AgentRole
	}{{"builder", agentwire.BuilderRole}, {"edge", agentwire.EdgeRole}} {
		t.Run(role.name, func(t *testing.T) {
			skipRootEdge(t, role.name)
			f := newEnrollFixture(t)
			fields := f.fields()
			for name, file := range map[string]string{"Identity": "node.key", "Certificate": "node.pem", "Journal": "journal.db"} {
				fields[name] = f.path(filepath.Join("state", file))
			}
			session := f.path(filepath.Join("state", "session.json"))
			t.Setenv(sessionConfigEnv, session)
			var output bytes.Buffer
			fields["Role"] = "workload"
			if code := runEnrollment(t.Context(), []string{"--bootstrap-config", f.template(fields)}, f.token(), &output); code != 2 || f.served() != 0 {
				t.Fatalf("a workload template was prepared: exit %d: %s", code, output.String())
			}
			fields["Role"] = role.name
			f.authority.set(func(a *enrollmentAuthority) { a.role, a.phase = role.wire, "issued" })
			if code := runEnrollment(t.Context(), []string{"--bootstrap-config", f.template(fields)}, f.token(), &output); code != 0 {
				t.Fatalf("the %s template did not enroll: exit %d: %s", role.name, code, output.String())
			}
			t.Setenv(sessionConfigEnv, "")
			t.Setenv(runtimeConfigEnv, registration(t, enrolledRegistration(t, role.name, session)))
			components := startRuntime(t)
			if hello := components.session.runner.Identity; hello.GetAgentId() != agent.String() || hello.GetEnrollmentGeneration() != 1 {
				t.Fatalf("the %s enrolled from its template speaks as %v", role.name, hello)
			}
			requireSealingKey(t, role.name, components.session, agent, f.state().SealingKey)
		})
	}
}

// TestEnrolledNodeRestartsWithTheKeyItsReturnRegistered keeps one valid sealing key per enrolled node
// (D-069): once its return is committed, the builder or edge forgets the key that its enrollment
// registered, and a restart of its service binds the returned generation and the key that the return
// registered without proving the return again.
func TestEnrolledNodeRestartsWithTheKeyItsReturnRegistered(t *testing.T) {
	t.Setenv(sessionConfigEnv, "")
	t.Setenv(edgeSessionConfigEnv, "")
	for _, role := range []string{"builder", "edge"} {
		t.Run(role, func(t *testing.T) {
			skipRootEdge(t, role)
			agent := enrollID("00000000-0000-4000-8000-0000000000d1")
			f := newReturnFixture(t, agent)
			enrolled := f.enrolled(role)
			t.Setenv(runtimeConfigEnv, registration(t, enrolledRegistration(t, role, f.path(filepath.Join("state", "session.json")))))
			first := startRuntime(t)
			requireSealingKey(t, role, first.session, agent, enrolled)
			current := f.approvedReturn(first.session)
			f.requireReturned(current, 2)
			committed := f.committed()
			requireSealingKey(t, role, current, agent, committed.SealingKey)
			if _, err := os.Lstat(f.path(filepath.Join("state", enrollmentStateFile))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the returned %s kept the sealing key that its enrollment registered: %v", role, err)
			}
			f.requireRestart(role, first, committed.SealingKey)
		})
	}
}

// TestNodeRestartsAfterItsReturnWithoutTheProvisionedKeyFile is the regression of B5-01: a builder or
// edge that an installer provisioned with a sealing key file and its return starts with that key, and
// once its return is committed, its restart binds the key that the return registered and no longer reads
// the file, which may then be gone. The edge that runs its session from the edge session file restarts the
// same way.
func TestNodeRestartsAfterItsReturnWithoutTheProvisionedKeyFile(t *testing.T) {
	t.Setenv(sessionConfigEnv, "")
	t.Setenv(edgeSessionConfigEnv, "")
	for _, role := range []string{"builder", "edge"} {
		t.Run(role, func(t *testing.T) {
			skipRootEdge(t, role)
			agent := enrollID("00000000-0000-4000-8000-0000000000d2")
			f := newReturnFixture(t, agent)
			t.Setenv(runtimeConfigEnv, registration(t, f.provisionedRegistration(role, true)))
			first := startRuntime(t)
			requireSealingKey(t, role, first.session, agent, provisionedScalar())
			current := f.approvedReturn(first.session)
			f.requireReturned(current, 2)
			committed := f.committed()
			requireSealingKey(t, role, current, agent, committed.SealingKey)
			if _, err := os.Lstat(f.path("sealing.key")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("previous sealing key remains: %v", err)
			}
			f.requireRestart(role, first, committed.SealingKey)
		})
	}
	t.Run("edge session file", func(t *testing.T) {
		skipRootEdge(t, "edge")
		agent := enrollID("00000000-0000-4000-8000-0000000000d3")
		f := newReturnFixture(t, agent)
		t.Setenv(runtimeConfigEnv, registration(t, f.provisionedRegistration("edge", false)))
		session := edgeSessionRegistration{Installation: enrollID(enrollInstallation), Organization: enrollID(enrollOrganization),
			Agent: agent, Target: enrollID(enrollTarget), Enrollment: 1, Trust: 1, Version: workcodec.EdgeRouteRequirement().Version,
			Certificate: f.path("node.pem"), PrivateKey: f.path("node.key"), CABundle: f.path("ca.pem"), CAFingerprint: f.fingerprint,
			NodeKeyID: "node-test", WorkKeyID: "work-test", WorkKey: hex.EncodeToString(f.signing),
			EnrollmentAddress: f.address, ReturnDirectory: f.path("state")}
		first, err := openConfiguredRuntime(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = first.Close() })
		if _, err := session.bind(t.Context(), f.address, first, nil); !errors.Is(err, errReturnPending) {
			t.Fatalf("an unapproved return bound a session: %v", err)
		}
		f.authority.approve()
		bound, err := session.bind(t.Context(), f.address, first, nil)
		if err != nil {
			t.Fatal(err)
		}
		bound.close()
		if _, err := os.Lstat(f.path("sealing.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("previous sealing key remains: %v", err)
		}
		_ = first.Close()
		restarted, err := openConfiguredRuntime(t.Context())
		if err != nil {
			t.Fatalf("the returned edge did not restart without its provisioned key file: %v", err)
		}
		t.Cleanup(func() { _ = restarted.Close() })
		again, err := session.bind(t.Context(), f.address, restarted, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer again.close()
		connector := again.session.Executor.(executor.Executor).Runtime.(edgeConnectorRuntime).connector
		if again.generation != 2 || f.authority.proofCount() != 2 || !reflect.DeepEqual(connector.key, connectorKeyFor(t, f.committed().SealingKey)) {
			t.Fatalf("the restarted edge binds generation %d without its returned key", again.generation)
		}
	})
}

// enrollRole enrolls a node whose configuration names role with the shipped enrollment command: its
// token names the server role wire, and the approval issues the identity right away.
func enrollRole(t *testing.T, role string, wire agentwire.AgentRole) *enrollFixture {
	t.Helper()
	f := newEnrollFixture(t)
	fields := f.fields()
	fields["Role"] = role
	f.configure(fields)
	f.authority.set(func(a *enrollmentAuthority) { a.role, a.phase = wire, "issued" })
	if err := f.run(t.Context(), f.token()); err != nil {
		t.Fatalf("%v: %s", err, f.output.String())
	}
	return f
}

// template writes the public enrollment template with fields and names its path.
func (f *enrollFixture) template(fields map[string]any) string {
	f.t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = os.Remove(f.path("template.json"))
	f.write("template.json", body, 0o644)
	return f.path("template.json")
}

// skipRootEdge skips the edge, whose tunnel connector the agent refuses to run as root.
func skipRootEdge(t *testing.T, role string) {
	t.Helper()
	if role == "edge" && os.Geteuid() == 0 {
		t.Skip("the edge tunnel connector does not run as root")
	}
}

// registration encodes the runtime registration that the service of a node reads from its environment.
func registration(t *testing.T, fields map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// enrolledRegistration is the registration of an enrolled builder or edge: it names the file that the
// enrollment completed and no session, journal or sealing key of its own.
func enrolledRegistration(t *testing.T, role, enrollment string) map[string]any {
	t.Helper()
	fields := map[string]any{"role": role, "runtime": "docker", "installationId": enrollInstallation, "targetId": enrollTarget,
		"dockerSocket": "/fixture.sock", "enrollmentFile": enrollment}
	fields[role] = roleRuntime(t, role)
	return fields
}

// roleRuntime is the builder or edge section of a registration. The edge runs a tunnel connector.
func roleRuntime(t *testing.T, role string) map[string]any {
	t.Helper()
	if role == "edge" {
		return map[string]any{
			"connector": map[string]any{"groupId": work.ID{10}.String(), "serverId": work.ID{11}.String(), "network": "codename-edge",
				"tokenDirectory": filepath.Join(t.TempDir(), "tokens")},
			"peers": []string{"10.0.0.2:8080"}, "directory": edgeDirectory(t), "listener": "127.0.0.1:8000", "entryPoint": "web",
		}
	}
	artifacts := filepath.Join(t.TempDir(), "artifacts")
	if err := os.Mkdir(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"dockerPath": "/usr/bin/false", "artifactDir": artifacts,
		"egress": map[string]any{"dns": "1.1.1.1", "protected": []string{"203.0.113.1/32"}}}
}

// startRuntime opens the runtime and binds the session that the registration in the environment names,
// as the agent process does when its service starts.
func startRuntime(t *testing.T) RuntimeComponents {
	t.Helper()
	components, err := openConfiguredRuntime(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = components.Close() })
	if components.session == nil {
		t.Fatal("the registration bound no session")
	}
	return components
}

// provisionedScalar is the scalar of the provisioned sealing key of the return fixtures.
func provisionedScalar() []byte {
	scalar := make([]byte, 32)
	for i := range scalar {
		scalar[i] = byte(i)
	}
	return scalar
}

// requireSealingKey checks that the session opens what the CP seals to the sealing key scalar alone: the
// builder's build material of the session's enrollment generation, or the edge's tunnel tokens.
func requireSealingKey(t *testing.T, role string, session *configuredSession, agent work.ID, scalar []byte) {
	t.Helper()
	bound := session.runner.Executor.(executor.Executor).Runtime
	if role == "edge" {
		if !reflect.DeepEqual(bound.(edgeConnectorRuntime).connector.key, connectorKeyFor(t, scalar)) {
			t.Fatal("the edge does not open tunnel tokens with its current sealing key")
		}
	} else {
		key, err := ecdh.X25519().NewPrivateKey(scalar)
		if err != nil {
			t.Fatal(err)
		}
		generation, node := work.Generation(session.runner.Identity.GetEnrollmentGeneration()), bound.(builderWork).vault.node
		if !bindsBuildMaterial(t, node, agent, generation, sha256.Sum256(key.PublicKey().Bytes())) ||
			bindsBuildMaterial(t, node, agent, generation, work.Digest{1}) {
			t.Fatalf("the builder of generation %d does not open build material with its current sealing key alone", generation)
		}
	}
}

// enrolled leaves the node as the shipped enrollment command does for role: the session file in its
// return directory names the enrolled identity, and the enrollment state keeps the sealing key that the
// enrollment registered, whose scalar it returns.
func (f *returnFixture) enrolled(role string) []byte {
	f.t.Helper()
	raw, err := json.Marshal(sessionConfig{
		Role: role, Identity: f.path("node.key"), Certificate: f.path("node.pem"), CA: f.path("ca.pem"),
		CAFingerprint: f.fingerprint, Journal: f.path("journal.db"), InstallationID: enrollID(enrollInstallation),
		OrganizationID: enrollID(enrollOrganization), AgentID: f.authority.agent, TargetID: enrollID(enrollTarget), EnrollmentGeneration: 1,
		TrustGeneration: 1, SigningKeyID: "work-test", SigningPublicKey: hex.EncodeToString(f.signing),
		EnrollmentAddress: f.address, ReturnDirectory: f.path("state"),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(filepath.Join("state", "session.json"), raw, 0o600)
	seal, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	state := enrollmentState{EnrollmentID: enrollRequest, SealingKey: seal.Bytes()}
	if err := writeReturnState(f.path(filepath.Join("state", enrollmentStateFile)), state); err != nil {
		f.t.Fatal(err)
	}
	return seal.Bytes()
}

// provisionedRegistration is the registration of a builder or edge that an installer provisioned with
// its identity, its return and a sealing key file, without enrollment state. Without session, the edge
// runs its session from the edge session file.
func (f *returnFixture) provisionedRegistration(role string, session bool) map[string]any {
	f.t.Helper()
	f.write("sealing.key", []byte(provisionedSealingKey), 0o600)
	fields := map[string]any{"role": role, "runtime": "docker", "installationId": enrollInstallation, "targetId": enrollTarget,
		"agentId": f.authority.agent.String(), "dockerSocket": "/fixture.sock", "journalPath": f.path("journal.db")}
	section := roleRuntime(f.t, role)
	key := section
	if role == "edge" {
		key = section["connector"].(map[string]any)
	}
	key["sealingKeyFile"], key["sealingPublicKey"] = f.path("sealing.key"), provisionedSealingPublic
	fields[role] = section
	if session {
		fields["session"] = f.runtimeSession()
	}
	return fields
}

// committed is the return that the node committed.
func (f *returnFixture) committed() returnedCredential {
	f.t.Helper()
	var committed returnedCredential
	if found, err := readReturnState(f.path(filepath.Join("state", "current.json")), &committed); !found || err != nil {
		f.t.Fatalf("the return was not committed: %v", err)
	}
	return committed
}

// requireRestart stops the node's first process and starts its service again: the restarted session binds
// the returned generation and the sealing key scalar that the return registered without proving it again.
func (f *returnFixture) requireRestart(role string, first RuntimeComponents, scalar []byte) {
	f.t.Helper()
	_ = first.Close()
	restarted, err := openConfiguredRuntime(f.t.Context())
	if err != nil {
		f.t.Fatalf("the returned %s did not restart: %v", role, err)
	}
	f.t.Cleanup(func() { _ = restarted.Close() })
	session, release, err := restarted.session.returned(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	release()
	f.requireReturned(session, 2)
	requireSealingKey(f.t, role, session, f.authority.agent, scalar)
	if session != restarted.session || f.authority.proofCount() != 2 {
		f.t.Fatalf("the restarted %s proved its return again: %d proofs", role, f.authority.proofCount())
	}
}
