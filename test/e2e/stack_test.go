//go:build linux && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	module = "github.com/codename-dev/codename/"
	// stackAccount is the installation owner the fixture approves.
	stackAccount = "e2e-owner@example.test"
	// stackSigningKey names the work signing key in the installation's trust keys.
	stackSigningKey = "work-e2e"

	// The API runs as the test's own user: the bootstrap socket sits in an API-only directory, which the local
	// operator reaches as the API user on an installed host. The other roles each get a user of their own.
	workerUID  = 21001
	gatewayUID = 21002
	signerUID  = 21004

	// The enrollment URL the API hands out is fixed to this port, so each stack takes a loopback address of its own.
	managementPort = "8443"
	gatewayPort    = "7443"
	enrollmentPort = "7444"

	// databaseDirectory is where the installation's database preparation leaves the role credentials, as the install
	// documentation places it. Every role container sees the stack's db/ there; each role reads its own
	// initial/<role>.dsn.
	databaseDirectory = "/etc/codename/db"
	// keysDirectory is the installation host's /etc/codename, where the installation's key setup leaves the role key
	// files and the checkpoint command the checkpoint credentials. The stack's etc/ stands for it.
	keysDirectory = "/etc/codename"

	// The role sockets the shipped units name. The worker serves registry inspection, over which the API compares
	// its storage keys with the worker's, and backup destination probes; the local root executor serves one backup
	// call at the executor base path.
	inspectionSocket = "/run/codename/registry-inspection/worker.sock"
	probeSocket      = "/run/codename/backup-probe/worker.sock"
	executorSocket   = "/run/codename/backup/executor"

	readyTimeout = 90 * time.Second

	// stackLabel marks every container and network of one stack, by the stack's prefix, and gateLabel, when the CI
	// runner set one, every resource of the runner's run, which the runner's residue check lists after the run.
	stackLabel = "codename.example/e2e-stack"
	gateLabel  = "codename.example/ir0-gate"
)

// fullStack is one installation: PostgreSQL, the four control-plane roles from the shipped codename-server binary, and
// its owner. Requests go through the management API; admin only observes and prepares what the installer owns.
type fullStack struct {
	t   *testing.T
	ctx context.Context

	// dir holds the binaries (bin/), each role's files, the role sockets (run/) and the database credentials the
	// installation's database preparation created (db/, root's).
	dir          string
	installation work.ID
	// address carries every listener of this installation.
	address   net.IP
	vmGateway net.IP
	admin     *pgx.Conn
	// server is the database server's address with its connection options, without a login: the role DSNs and the
	// databases the local root prepares name it.
	server url.URL
	api    *managementClient
	owner  ownerAccount
	// org is the organization the owner's bootstrap created.
	org string
	// nodeCA is the DER node CA and workKey the work signing public key, which a node pins at enrollment.
	nodeCA  []byte
	workKey ed25519.PublicKey

	prefix string
	// labels are what the stack's containers and networks carry; engine lists, inspects and removes them.
	labels   map[string]string
	engine   *client.Client
	commands map[string][]string
	// roleOptions are the container options a scenario's preparation adds to a role each time the role starts.
	roleOptions map[string][]string
	apiEnv      map[string]string
	gatewayEdge *endpoint
	isolation   string
	// tokenKey is the enrollment token key the signer and the API share.
	tokenKey [32]byte

	// lab is the stack's stand-in for the public internet: a network of public addresses that the roles reach by name
	// from the role network's namespace, the only network they have.
	lab *labNetwork

	// dind holds the node daemons once a test asked for them.
	dind []testkit.DinDNode
	// record is what the stack and its views add while subtests run.
	record *stackRecord
}

// stackRecord is what the tests and agent runs of one stack add while subtests run, under mu: canaries are the
// credentials the fixture handled beyond the owner's, agents the agent runs it started. The stack and its views share it.
type stackRecord struct {
	mu       sync.Mutex
	canaries [][]byte
	agents   []*agentProcess
}

// in is the stack as a subtest uses it: the same installation, roles, lab, owner and record, with the subtest's T and
// context. A fixture step that fails through the view ends the subtest that took it, never a test further up, and what
// the view starts is removed when that subtest ends. A view must not start the node daemons: daemons keeps them in the
// stack it was called on.
func (s *fullStack) in(t *testing.T) *fullStack {
	view, lab := *s, *s.lab
	view.t, view.ctx, lab.t = t, t.Context(), t
	view.lab = &lab
	return &view
}

// startFullStack builds the shipped binaries, prepares PostgreSQL and the installation, starts the role network and in it
// signer, worker, gateway and API, checks that the roles reach the lab and nothing else, and approves the owner. Each
// prepare step runs once the key files are in place and before the role network starts: it may start lab services, list
// their hosts with the lab and set what the roles take. It skips where the PostgreSQL fixture is not enabled.
func startFullStack(t *testing.T, prepare ...func(*fullStack)) *fullStack {
	t.Helper()
	return startStackProfile(t, "standard", prepare...)
}

func startStackProfile(t *testing.T, isolation string, prepare ...func(*fullStack)) *fullStack {
	t.Helper()
	_, adminDSN := testkit.Postgres(t)
	if os.Geteuid() == 0 {
		t.Fatal("the stack needs a non-root user: control-plane roles refuse to run as root")
	}
	s := &fullStack{t: t, ctx: t.Context(), installation: newWorkID(t), prefix: "cn-e2e-" + strings.ToLower(rand.Text()[:10]),
		commands: map[string][]string{}, record: &stackRecord{}, isolation: isolation}
	s.labels = resourceLabels(s.prefix)
	engine, err := client.New(client.FromEnv)
	require(t, err)
	t.Cleanup(func() { _ = engine.Close() })
	s.engine = engine
	// Registered before any resource, the check runs after every other cleanup of the stack.
	t.Cleanup(s.leftovers)
	s.dir = s.directory()
	s.address = s.reserveAddress()
	if vmGateway := os.Getenv("CN_TEST_VM_GATEWAY"); vmGateway != "" {
		s.vmGateway = net.ParseIP(vmGateway)
		if s.vmGateway.To4() == nil || !s.vmGateway.IsPrivate() || s.vmGateway.IsLoopback() {
			t.Fatal("CN_TEST_VM_GATEWAY must be the CP VM's private IPv4 address")
		}
	}
	s.lab = s.startLab()
	s.build()
	s.database(adminDSN)
	s.trust()
	token := s.initialize()
	s.canary("setup token", []byte(token))
	s.secretKeys()
	for _, setup := range prepare {
		setup(s)
	}
	s.startRoleNetwork(databaseAddress(t, adminDSN))
	s.startSigner()
	s.startWorker()
	s.startGateway()
	s.startAPI()
	s.checkLabEgress()
	s.owner = s.api.approveOwner(t, token, stackAccount)
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.organizations WHERE installation_id=$1",
		s.installation.String()).Scan(&s.org))
	return s
}

// Origin is the management origin of the installation.
func (s *fullStack) origin() string {
	return "https://" + net.JoinHostPort(s.address.String(), managementPort)
}

// Gateway is the address nodes hold their session with and Enrollment the one they enroll at.
func (s *fullStack) gateway() string { return net.JoinHostPort(s.gatewayIP().String(), gatewayPort) }
func (s *fullStack) enrollment() string {
	return net.JoinHostPort(s.gatewayIP().String(), enrollmentPort)
}

func (s *fullStack) gatewayIP() net.IP {
	if s.vmGateway != nil {
		return s.vmGateway
	}
	return s.address
}

// Binary is the path of a shipped binary: codename-server, codename-agent or codename.
func (s *fullStack) binary(name string) string { return filepath.Join(s.dir, "bin", name) }

func (s *fullStack) directory() string {
	s.t.Helper()
	dir, err := os.MkdirTemp("", "cn-e2e-")
	require(s.t, err)
	s.t.Cleanup(func() {
		// Role users own the files and sockets they were handed; take them back before removing the tree.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		args := append(append([]string{"run", "--rm"}, labelOptions(s.labels)...), "--network", "none", "-v", dir+":/lab",
			"--entrypoint", "/bin/chown", testkit.OCIImage, "-R", strconv.Itoa(os.Geteuid()), "/lab")
		if out, err := execargv.RunProductFixtureDocker(ctx, args...); err != nil {
			s.t.Errorf("reclaim %s: %v: %s", dir, err, redacted(out))
		}
		if err := os.RemoveAll(dir); err != nil {
			s.t.Errorf("remove %s: %v", dir, err)
		}
	})
	require(s.t, os.Chmod(dir, 0o755))
	// The key setup takes etc/ and recovery/ over as root.
	for _, sub := range []string{"bin", "run", "signer", "worker", "gateway", "etc", "recovery", "lab"} {
		require(s.t, os.Mkdir(filepath.Join(dir, sub), 0o755))
	}
	// The database preparation takes this directory over as root; every role passes through it to its credential.
	require(s.t, os.Mkdir(filepath.Join(dir, "db"), 0o711))
	for _, sub := range []string{"api", "api/bootstrap"} {
		require(s.t, os.Mkdir(filepath.Join(dir, sub), 0o700))
	}
	// As the shipped tmpfiles do, each socket directory hands its group to the sockets created in it. The roles share
	// the test's group as the shipped units share theirs.
	for _, sub := range []string{"run/sign", "run/session", "run/enrollment-lookup", "run/registry-inspection", "run/backup-probe",
		"run/backup"} {
		path := filepath.Join(dir, sub)
		require(s.t, os.Mkdir(path, 0o750))
		require(s.t, os.Chmod(path, os.ModeSetgid|0o750))
	}
	if socket := filepath.Join(dir, "api/bootstrap/local.sock"); len(socket) > 100 {
		s.t.Fatalf("the bootstrap socket path %q does not fit a Unix socket address; set a shorter TMPDIR", socket)
	}
	return dir
}

// reserveAddress picks a loopback address whose three ports are free. Every address of 127.0.0.0/8 is local, and no
// other stack on the host picks the same one while this one holds its listeners.
func (s *fullStack) reserveAddress() net.IP {
	s.t.Helper()
	for range 20 {
		var octets [3]byte
		_, _ = rand.Read(octets[:])
		address := net.IPv4(127, 16+octets[0]%200, octets[1], 2+octets[2]%250)
		free := true
		for _, port := range []string{managementPort, gatewayPort, enrollmentPort} {
			listener, err := (&net.ListenConfig{}).Listen(s.ctx, "tcp4", net.JoinHostPort(address.String(), port))
			if err != nil {
				free = false
				break
			}
			require(s.t, listener.Close())
		}
		if free {
			return address
		}
	}
	s.t.Fatal("no loopback address with free control-plane ports")
	return nil
}

// build places the shipped binaries in the stack directory. CN_TEST_VM_BINARY_DIR names binaries built earlier, such as
// a verified candidate installation or CI's build-boot output; CN_TEST_VM_BINARY_SHA256, when set, names the JSON object
// of their SHA-256 digests, and a copy whose bytes do not match its digest stops the test before anything runs it.
func (s *fullStack) build() {
	s.t.Helper()
	var digests map[string]string
	if manifest := os.Getenv("CN_TEST_VM_BINARY_SHA256"); manifest != "" {
		if os.Getenv("CN_TEST_VM_BINARY_DIR") == "" {
			s.t.Fatal("CN_TEST_VM_BINARY_SHA256 needs CN_TEST_VM_BINARY_DIR")
		}
		data, err := os.ReadFile(manifest)
		require(s.t, err)
		require(s.t, json.Unmarshal(data, &digests))
	}
	for _, name := range []string{"codename-server", "codename-agent", "codename"} {
		if binDir := os.Getenv("CN_TEST_VM_BINARY_DIR"); binDir != "" {
			data, err := os.ReadFile(filepath.Join(binDir, name))
			require(s.t, err)
			if digests != nil {
				if sum := sha256.Sum256(data); digests[name] == "" || fmt.Sprintf("%x", sum) != digests[name] {
					s.t.Fatalf("prebuilt %s does not match its recorded SHA-256 digest", name)
				}
			}
			require(s.t, os.WriteFile(s.binary(name), data, 0o755))
			continue
		}
		out, err := execargv.RunProductFixtureGo(s.ctx, "build", "-o", s.binary(name), module+"cmd/"+name)
		if err != nil {
			s.t.Fatalf("build %s: %v: %s", name, err, redacted(out))
		}
		require(s.t, os.Chmod(s.binary(name), 0o755))
	}
}

// database runs the shipped database preparation as the installation host's root, as the install documentation
// describes: codename-server install database creates the base roles, one login per role, the River schema with this
// installation's access policy and the schema through the pinned goose, and prints the directory that holds each
// role's DSN. Its inputs, the administrator's DSN and the login configuration, are root-owned 0400 files. The goose
// it runs is CN_TEST_GOOSE's, copied to the default tool path as root's. Afterwards the fixture writes the API's other
// files with its identity key.
func (s *fullStack) database(adminDSN string) {
	s.t.Helper()
	admin, err := pgx.Connect(s.ctx, adminDSN)
	require(s.t, err)
	s.t.Cleanup(func() { _ = admin.Close(context.Background()) })
	s.admin = admin
	server, err := url.Parse(adminDSN)
	require(s.t, err)
	server.User, server.Path = nil, ""
	s.server = *server
	goose := os.Getenv("CN_TEST_GOOSE")
	if info, err := os.Stat(goose); goose == "" || err != nil || !info.Mode().IsRegular() {
		s.t.Fatal("CN_TEST_GOOSE must name the pinned goose (scripts/ci/install-tool goose): the installation's " +
			"database preparation runs it")
	}
	roles := map[string]map[string]int{}
	for role, uid := range map[string]int{"api": os.Geteuid(), "worker": workerUID, "gateway": gatewayUID,
		"signer": signerUID, "recovery": 0, "backup": 0, "migrator": 0} {
		roles[role] = map[string]int{"uid": uid}
	}
	logins, err := json.Marshal(map[string]any{"dsn_file": "/etc/codename/database-admin.dsn",
		"directory": databaseDirectory, "roles": roles})
	require(s.t, err)
	input := filepath.Join(s.dir, "install", "database")
	require(s.t, os.MkdirAll(input, 0o700))
	for name, data := range map[string][]byte{"database-admin.dsn": []byte(adminDSN), "install-database.json": logins} {
		require(s.t, os.WriteFile(filepath.Join(input, name), data, 0o600))
	}
	const script = `umask 077; mkdir -p /etc/codename /usr/local/libexec/codename; ` +
		`cp /in/database-admin.dsn /in/install-database.json /etc/codename/; ` +
		`chmod 0400 /etc/codename/database-admin.dsn /etc/codename/install-database.json; ` +
		`cp /goose /usr/local/libexec/codename/goose; chown 0:0 "$2"; chmod 0711 "$2"; ` +
		`/codename-server install database --installation "$1" --db-logins-file /etc/codename/install-database.json`
	printed := s.rootCommand("the database preparation", "--rm", "--network", "host", "--user", "0:0", "-v", input+":/in:ro",
		"-v", goose+":/goose:ro", "-v", filepath.Join(s.dir, "db")+":"+databaseDirectory,
		"-v", s.binary("codename-server")+":/codename-server:ro", "--entrypoint", "/bin/sh", testkit.OCIImage, "-ec", script,
		"install-database", s.installation.String(), databaseDirectory)
	s.expectPrinted("the database preparation", printed, databaseDirectory+"/initial\n")
	require(s.t, os.RemoveAll(input))
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	defer clear(key)
	s.apiEnv = writeAPIFiles(s.t, filepath.Join(s.dir, "api"), key, "", s.address)
	s.apiEnv["CODENAME_DATABASE_DSN_FILE"] = roleDSNFile("api")
}

// roleDSNFile is the path, inside every role container, of the DSN the database preparation created for a role.
func roleDSNFile(role string) string { return databaseDirectory + "/initial/" + role + ".dsn" }

// initialize runs the shipped install initialization as the installation host's root, as the install documentation
// describes: codename-server init --access creates the installation with its first work signing key in one transaction
// and writes the setup token to a root-only file. It reads the recovery login's DSN where the database preparation
// left it. The fixture first copies its other inputs, the API's identity key and the raw work signing public key, into
// root-owned 0600 files, and afterwards hands the token file to the test's user to read. It returns the setup token.
func (s *fullStack) initialize() string {
	s.t.Helper()
	input, output := filepath.Join(s.dir, "install", "in"), filepath.Join(s.dir, "install", "out")
	require(s.t, os.MkdirAll(input, 0o700))
	require(s.t, os.Mkdir(output, 0o700))
	identity, err := os.ReadFile(filepath.Join(s.dir, "api", "identity.key"))
	require(s.t, err)
	defer clear(identity)
	for name, data := range map[string][]byte{"identity.key": identity, "work.pub": s.workKey} {
		require(s.t, os.WriteFile(filepath.Join(input, name), data, 0o600))
	}
	const script = `umask 077; mkdir -p /etc/codename; cp /in/identity.key /in/work.pub /etc/codename/; ` +
		`/codename-server init --access local --isolation "$7" --installation "$1" --management-origin "$2" ` +
		`--recovery-dsn-file "$6" --identity-key-file /etc/codename/identity.key ` +
		`--work-key-id "$3" --work-public-key-file /etc/codename/work.pub --work-key-expires-at "$4"; ` +
		`cp /etc/codename/setup-token /out/setup-token; chown "$5" /out/setup-token`
	printed := s.rootCommand("the install initialization", "--rm", "--network", "host", "--user", "0:0", "-v", input+":/in:ro", "-v", output+":/out",
		"-v", filepath.Join(s.dir, "db")+":"+databaseDirectory+":ro",
		"-v", s.binary("codename-server")+":/codename-server:ro", "--entrypoint", "/bin/sh", testkit.OCIImage, "-ec", script, "init",
		s.installation.String(), s.origin(), stackSigningKey, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339),
		fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), roleDSNFile("recovery"), s.isolation)
	s.expectPrinted("the install initialization", printed, "/etc/codename/setup-token\n")
	require(s.t, os.RemoveAll(input))
	token, err := os.ReadFile(filepath.Join(output, "setup-token"))
	require(s.t, err)
	require(s.t, os.Remove(filepath.Join(output, "setup-token")))
	return string(token)
}

// secretKeys runs the shipped key setup as the installation host's root, as the install documentation describes before
// the first administrator: codename-server init --api-uid --worker-uid writes, all 0400, the installation master key and
// the purpose keys wrapped to it for the worker and their public recipients for the API into /etc/codename, and the
// master key's recovery kit copy into a root-only directory. Each role later mounts the files its shipped unit names.
// The same root prepares what the checkpoint and backup commands use: the checkpoint credential directory with the
// owner and mode the checkpoint command gives it, created now because the worker mounts it when it starts, and the
// executor socket directory, root's with the worker's group, as the backup documentation asks. The key setup reports
// its outcome on its standard error, which the script hands to the output the fixture reads.
func (s *fullStack) secretKeys() {
	s.t.Helper()
	const script = `umask 077; chown 0:0 /etc/codename /recovery; chmod 0755 /etc/codename; chmod 0700 /recovery; ` +
		`mkdir -m 0755 /etc/codename/checkpoint-credential.d; chown 0 /executor; chmod 2750 /executor; ` +
		`/codename-server init --api-uid "$1" --worker-uid "$2" --recovery-kit-file /recovery/master.age 2>&1`
	printed := s.rootCommand("the key setup", "--rm", "--network", "none", "--user", "0:0", "-v", filepath.Join(s.dir, "etc")+":"+keysDirectory,
		"-v", filepath.Join(s.dir, "recovery")+":/recovery", "-v", filepath.Join(s.dir, "run/backup")+":/executor",
		"-v", s.binary("codename-server")+":/codename-server:ro", "--entrypoint", "/bin/sh", testkit.OCIImage, "-ec", script, "keys",
		strconv.Itoa(os.Geteuid()), strconv.Itoa(workerUID))
	s.expectPrinted("the key setup", printed, "control-plane secret key files ready\n")
}

// rootCommand runs a command of the installation host's root in a container of the stack. Such a command handles key
// material and database passwords the run does not list, so neither its failure nor what it printed is shown.
func (s *fullStack) rootCommand(what string, args ...string) []byte {
	s.t.Helper()
	// What the command printed is its standard output alone: the engine's diagnostics, an image pull's progress among
	// them, go apart, and a failure counts them with the output without showing either.
	var diagnostics bytes.Buffer
	out, err := execargv.RunProductFixtureDockerStdout(s.ctx, &diagnostics,
		append(append([]string{"run"}, labelOptions(s.labels)...), args...)...)
	if err != nil {
		s.t.Fatalf("%s failed: %v; its output: %s; its diagnostics: %s", what, err, withheld(out), withheld(diagnostics.Bytes()))
	}
	return out
}

// expectPrinted requires that a root command printed exactly want; anything else is not shown.
func (s *fullStack) expectPrinted(what string, printed []byte, want string) {
	s.t.Helper()
	if string(printed) != want {
		s.t.Fatalf("%s printed %s, want only %q", what, withheld(printed), want)
	}
}

// keyFile is the mount of one key file from the stack's etc/ at the path the shipped unit names.
func (s *fullStack) keyFile(name string) []string {
	return []string{"-v", filepath.Join(s.dir, "etc", name) + ":" + keysDirectory + "/" + name + ":ro"}
}

func (s *fullStack) write(name string, data []byte, mode os.FileMode) {
	s.t.Helper()
	require(s.t, os.WriteFile(filepath.Join(s.dir, name), data, mode))
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// trust creates the node CA, the gateway's server certificate, the work signing key and the enrollment token key. The
// install initialization registers the work signing key's public half as the installation's trust key.
func (s *fullStack) trust() {
	s.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootDER, rootKey, err := pki.CreateRoot(now.Add(-time.Hour), 72*time.Hour)
	require(s.t, err)
	s.nodeCA = rootDER
	root, err := x509.ParseCertificate(rootDER)
	require(s.t, err)
	s.write("ca.pem", pemBlock("CERTIFICATE", rootDER), 0o644)
	s.write("api/node-ca.pem", pemBlock("CERTIFICATE", rootDER), 0o600)

	serverPublic, serverKey, err := ed25519.GenerateKey(rand.Reader)
	require(s.t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require(s.t, err)
	template := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{s.gatewayIP()}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	certificate, err := x509.CreateCertificate(rand.Reader, template, root, serverPublic, rootKey)
	require(s.t, err)
	s.write("gateway/tls.crt", pemBlock("CERTIFICATE", certificate), 0o644)
	private, err := x509.MarshalPKCS8PrivateKey(serverKey)
	require(s.t, err)
	s.write("gateway/tls.key", pemBlock("PRIVATE KEY", private), 0o400)

	var seed, tokenKey [32]byte
	_, _ = rand.Read(seed[:])
	_, _ = rand.Read(tokenKey[:])
	s.write("signer/work.seed", seed[:], 0o400)
	s.write("signer/node-ca.seed", rootKey.Seed(), 0o400)
	s.write("signer/enrollment-token.key", tokenKey[:], 0o400)
	s.write("api/enrollment-token.key", tokenKey[:], 0o400)
	s.workKey = ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	s.tokenKey = tokenKey
	clear(seed[:])
	clear(tokenKey[:])
}

// NodeCAFingerprint is the SHA-256 of the node CA a node pins.
func (s *fullStack) nodeCAFingerprint() work.Digest { return sha256.Sum256(s.nodeCA) }

type endpoint struct {
	Path    string
	PeerUID int
}

const (
	workSocket    = "/run/codename/sign/work.sock"
	sessionSocket = "/run/codename/session/agent.sock"
	lookupSocket  = "/run/codename/enrollment-lookup/lookup.sock"
)

func (s *fullStack) startSigner() {
	s.t.Helper()
	s.own(signerUID, "run/sign", "run/session")
	s.startConfigured("signer", signerUID, map[string]any{
		"SigningSeed": "/etc/codename/signer/work.seed", "NodeCAKey": "/etc/codename/signer/node-ca.seed",
		"SigningKeyID": stackSigningKey, "NodeCA": "/etc/codename/ca.pem",
		"EnrollmentTokenKey":     "/etc/codename/signer/enrollment-token.key",
		"EnrollmentLookupSocket": endpoint{lookupSocket, os.Geteuid()},
		"WorkerSocket":           endpoint{workSocket, workerUID}, "GatewaySocket": endpoint{sessionSocket, gatewayUID},
	}, "-v", s.dir+"/run/sign:/run/codename/sign", "-v", s.dir+"/run/session:/run/codename/session",
		"-v", s.dir+"/run/enrollment-lookup:/run/codename/enrollment-lookup:ro")
	s.wait("the signer's work and session sockets", "signer", func() bool {
		_, work := os.Stat(filepath.Join(s.dir, "run/sign/work.sock"))
		_, session := os.Stat(filepath.Join(s.dir, "run/session/agent.sock"))
		return work == nil && session == nil
	})
}

// startWorker starts the worker with the environment its shipped unit and the install documentation give it: the
// storage key files, the registry inspection socket it serves to the API, the backup probe socket it serves to the API
// and the local executor's base path, and the checkpoint credentials the checkpoint command leaves.
func (s *fullStack) startWorker() {
	s.t.Helper()
	s.startWorkerWith(nil, nil)
}

// startWorkerWith starts the worker as startWorker does, with config's entries added to its server.json and mounts to
// its container options: a scenario that enabled a worker feature after the stack started restarts the worker with it.
func (s *fullStack) startWorkerWith(config map[string]any, mounts []string) {
	s.t.Helper()
	s.own(workerUID, "run/registry-inspection", "run/backup-probe")
	api := strconv.Itoa(os.Geteuid())
	options := []string{"-v", s.dir + "/run/sign:/run/codename/sign:ro",
		"-v", s.dir + "/run/registry-inspection:/run/codename/registry-inspection",
		"-v", s.dir + "/run/backup-probe:/run/codename/backup-probe", "-v", s.dir + "/run/backup:/run/codename/backup:ro",
		"-v", s.dir + "/etc/checkpoint-credential.d:" + keysDirectory + "/checkpoint-credential.d:ro"}
	options = append(append(append(options, s.keyFile("secret-master.age")...), s.keyFile("secret-keys.json")...), s.lab.trust()...)
	for name, value := range map[string]string{
		"CODENAME_SECRET_MASTER_KEY_FILE": keysDirectory + "/secret-master.age", "CODENAME_SECRET_KEYS_FILE": keysDirectory + "/secret-keys.json",
		"CODENAME_REGISTRY_INSPECTION_SOCKET": inspectionSocket, "CODENAME_REGISTRY_INSPECTION_API_UID": api,
		"CODENAME_BACKUP_PROBE_SOCKET": probeSocket, "CODENAME_BACKUP_API_UID": api, "CODENAME_BACKUP_EXECUTOR_SOCKET": executorSocket,
	} {
		options = append(options, "-e", name+"="+value)
	}
	settings := map[string]any{
		"WorkerPrincipal": newWorkID(s.t).String(), "WorkerSocket": endpoint{workSocket, signerUID}, "ReleaseRollouts": true,
	}
	for key, value := range config {
		settings[key] = value
	}
	s.startConfigured("worker", workerUID, settings, append(options, mounts...)...)
	s.wait("the worker's database sessions and the sockets it serves", "worker", func() bool {
		_, inspection := os.Stat(filepath.Join(s.dir, "run/registry-inspection/worker.sock"))
		_, probe := os.Stat(filepath.Join(s.dir, "run/backup-probe/worker.sock"))
		return inspection == nil && probe == nil && s.sessions("worker") > 0
	})
}

func (s *fullStack) startGateway() {
	s.t.Helper()
	config := map[string]any{
		"Listen":           net.JoinHostPort(s.address.String(), gatewayPort),
		"EnrollmentListen": net.JoinHostPort(s.address.String(), enrollmentPort), "NodeCA": "/etc/codename/ca.pem",
		"TLSKey": "/etc/codename/gateway/tls.key", "TLSCertificate": "/etc/codename/gateway/tls.crt",
		"GatewaySocket": endpoint{sessionSocket, signerUID},
	}
	if s.gatewayEdge != nil {
		config["EdgeRelay"] = s.gatewayEdge
	}
	s.startConfigured("gateway", gatewayUID, config, "-v", s.dir+"/run/session:/run/codename/session:ro")
	s.wait("the gateway's session and enrollment listeners", "gateway", func() bool {
		return s.reaches("gateway") && s.reaches("enrollment")
	})
}

// sessions counts the database sessions of a role's logins: those the database preparation created as members of
// codename_<role>, named cn_<role>_<suffix>.
func (s *fullStack) sessions(role string) int {
	s.t.Helper()
	var count int
	require(s.t, s.admin.QueryRow(s.ctx, `SELECT count(*) FROM pg_stat_activity a
JOIN pg_auth_members m ON m.member=a.usesysid
WHERE m.roleid=to_regrole($1) AND starts_with(a.usename::text, $2)`, "codename_"+role, "cn_"+role+"_").Scan(&count))
	return count
}

// startAPI starts the API role from its environment, the way the shipped unit reads /etc/codename/api/environment.
func (s *fullStack) startAPI() {
	s.t.Helper()
	api := filepath.Join(s.dir, "api")
	env := s.apiEnv
	env["CODENAME_INSTALLATION_ID"] = s.installation.String()
	env["CODENAME_MANAGEMENT_ADDRESS"] = net.JoinHostPort(s.address.String(), managementPort)
	env["CODENAME_BOOTSTRAP_SOCKET"] = filepath.Join(api, "bootstrap/local.sock")
	env["CODENAME_ENROLLMENT_LOOKUP_SOCKET"] = lookupSocket
	env["CODENAME_ENROLLMENT_LOOKUP_SIGNER_UID"] = strconv.Itoa(signerUID)
	env["CODENAME_ENROLLMENT_URL"] = "https://" + s.enrollment()
	env["CODENAME_ENROLLMENT_TOKEN_KEY_FILE"] = filepath.Join(api, "enrollment-token.key")
	env["CODENAME_ENROLLMENT_CA_FILE"] = filepath.Join(api, "node-ca.pem")
	// As the shipped unit and the install documentation configure it, the API seals secret values to the public
	// recipients, compares their key IDs with the worker over the registry inspection socket and has the worker probe
	// backup destinations.
	env["CODENAME_SECRET_RECIPIENTS_FILE"] = keysDirectory + "/secret-recipients.json"
	env["CODENAME_REGISTRY_INSPECTION_SOCKET"] = inspectionSocket
	env["CODENAME_REGISTRY_INSPECTION_WORKER_UID"] = strconv.Itoa(workerUID)
	env["CODENAME_BACKUP_PROBE_SOCKET"] = probeSocket
	env["CODENAME_BACKUP_WORKER_UID"] = strconv.Itoa(workerUID)
	// The API's files keep their host paths, so the environment written for them holds inside the container too. Its
	// DSN is the one the database preparation left for it.
	options := []string{"-v", api + ":" + api, "-v", s.dir + "/run/enrollment-lookup:/run/codename/enrollment-lookup",
		"-v", s.dir + "/db:" + databaseDirectory + ":ro",
		"-v", s.dir + "/run/registry-inspection:/run/codename/registry-inspection:ro",
		"-v", s.dir + "/run/backup-probe:/run/codename/backup-probe:ro"}
	options = append(append(options, s.keyFile("secret-recipients.json")...), s.lab.trust()...)
	for name, value := range env {
		options = append(options, "-e", name+"="+value)
	}
	s.runRole("api", os.Geteuid(), options...)
	socket := env["CODENAME_BOOTSTRAP_SOCKET"]
	s.api = newManagementClient(s.t, controlPlaneReady{Origin: s.origin(), CA: filepath.Join(api, "ca.pem"), Socket: socket})
	// Every reply the stack reads passes the same credential scan as the role logs.
	s.api.inspect = func(t *testing.T, reply apiReply) { s.scanReply(t, reply) }
	s.wait("the bootstrap socket and the management listener", "api", func() bool {
		_, err := os.Stat(socket)
		return err == nil && s.reaches("api")
	})
	decode(s.t, s.api.bootstrap(s.t, http.MethodGet, "/api/v1/bootstrap/status", "", nil), http.StatusOK, "bootstrap status", nil)
	decode(s.t, s.api.call(s.t, http.MethodGet, "/api/v1/access", "", nil, nil), http.StatusUnauthorized, "access without a session", nil)
}

// own hands paths under Dir, with what they hold, to a role user. The role containers run without privileges, so a
// short-lived one does it.
func (s *fullStack) own(uid int, paths ...string) {
	s.t.Helper()
	args := []string{"--rm", "--network", "none", "-v", s.dir + ":/lab", "--entrypoint", "/bin/chown", testkit.OCIImage,
		"-R", strconv.Itoa(uid)}
	for _, path := range paths {
		args = append(args, "/lab/"+path)
	}
	s.run(args...)
}

func (s *fullStack) docker(args ...string) []byte {
	s.t.Helper()
	out, err := execargv.RunProductFixtureDocker(s.ctx, args...)
	if err != nil {
		s.t.Fatalf("docker %s: %v: %s", args[0], err, redacted(out))
	}
	return out
}

// run runs a container of the stack, which carries the stack's labels.
func (s *fullStack) run(args ...string) []byte {
	s.t.Helper()
	return s.docker(append(append([]string{"run"}, labelOptions(s.labels)...), args...)...)
}

// resourceLabels are the labels of one stack's containers and networks.
func resourceLabels(stack string) map[string]string {
	labels := map[string]string{stackLabel: stack}
	if gate := os.Getenv("CODENAME_IR0_GATE_ID"); gate != "" {
		labels[gateLabel] = gate
	}
	return labels
}

func labelOptions(labels map[string]string) []string {
	var options []string
	for _, name := range slices.Sorted(maps.Keys(labels)) {
		options = append(options, "--label", name+"="+labels[name])
	}
	return options
}

// databaseAddress is the loopback address of the PostgreSQL fixture, which the role DSNs name too.
func databaseAddress(t *testing.T, dsn string) netip.AddrPort {
	t.Helper()
	parsed, err := url.Parse(dsn)
	require(t, err)
	address, err := netip.ParseAddrPort(parsed.Host)
	require(t, err)
	if !address.Addr().IsLoopback() {
		t.Fatalf("the PostgreSQL fixture listens on %s, not on a loopback address", address)
	}
	return address
}

// startConfigured writes a role's server.json where the shipped role reads it by default and hands the role its
// directory, as the shipped tmpfiles do for /etc/codename/<role>. The role's DSN is the one the database preparation
// left for it.
func (s *fullStack) startConfigured(role string, uid int, config map[string]any, options ...string) {
	s.t.Helper()
	config["Installation"], config["DatabaseDSNFile"] = s.installation.String(), roleDSNFile(role)
	encoded, err := json.Marshal(config)
	require(s.t, err)
	s.write(role+"/server.json", encoded, 0o400)
	require(s.t, os.Chmod(filepath.Join(s.dir, role), 0o700))
	s.own(uid, role)
	s.runRole(role, uid, append([]string{"-v", s.dir + "/" + role + ":/etc/codename/" + role + ":ro",
		"-v", s.dir + "/ca.pem:/etc/codename/ca.pem:ro", "-v", s.dir + "/db:" + databaseDirectory + ":ro"}, options...)...)
}

func (s *fullStack) container(role string) string { return s.prefix + "-" + role }

// runRole starts a role in the role network's namespace.
func (s *fullStack) runRole(role string, uid int, options ...string) {
	s.t.Helper()
	args := append(append([]string{"run"}, labelOptions(s.labels)...), "-d", "--name", s.container(role),
		"--network", "container:"+s.container(roleNetworkRole), "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", fmt.Sprintf("%d:%d", uid, uid), "--group-add", strconv.Itoa(os.Getegid()),
		"-v", s.binary("codename-server")+":/codename-server:ro")
	args = append(args, options...)
	args = append(args, s.roleOptions[role]...)
	s.commands[role] = append(args, "--entrypoint", "/codename-server", testkit.OCIImage, "--role", role)
	s.removeOnCleanup(role)
	s.docker(s.commands[role]...)
}

// removeOnCleanup stops and removes a container of the stack when the test ends, after showing its log when the test
// failed. A container that is gone already counts as removed; any other failure to stop or remove it fails the test.
func (s *fullStack) removeOnCleanup(role string) {
	s.t.Cleanup(func() {
		if s.t.Failed() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			out, err := execargv.RunProductFixtureDocker(ctx, "logs", "--tail", "200", s.container(role))
			cancel()
			if err == nil {
				showOutput(s.t, role+" log", out)
			}
		}
		s.removeContainer(role)
	})
}

func (s *fullStack) removeContainer(role string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := removeStackContainer(ctx, s.engine, s.container(role)); err != nil {
		s.t.Errorf("the %s container: %v", role, err)
	}
}

// removeStackContainer stops a container and removes it. A container the engine does not have counts as removed, so a
// cleanup after the test removed it passes; any other failure, a refusal or a request that never reached the engine, is
// returned for the caller to fail its test.
func removeStackContainer(ctx context.Context, engine *client.Client, name string) error {
	grace := 5
	var failed error
	if _, err := engine.ContainerStop(ctx, name, client.ContainerStopOptions{Timeout: &grace}); err != nil && !errdefs.IsNotFound(err) {
		failed = fmt.Errorf("stop %s: %w", name, err)
	}
	if _, err := engine.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true}); err != nil && !errdefs.IsNotFound(err) {
		failed = errors.Join(failed, fmt.Errorf("remove %s: %w", name, err))
	}
	return failed
}

// inspect returns what the engine holds for a container of the stack.
func (s *fullStack) inspect(role string) container.InspectResponse {
	s.t.Helper()
	inspected, err := s.engine.ContainerInspect(s.ctx, s.container(role), client.ContainerInspectOptions{})
	require(s.t, err)
	return inspected.Container
}

// resources lists the names of the stack's containers and networks. Each must carry the runner's label when the runner
// set one.
func (s *fullStack) resources(ctx context.Context) (containers, networks []string, err error) {
	filters := make(client.Filters).Add("label", stackLabel+"="+s.prefix)
	listed, err := s.engine.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filters})
	if err != nil {
		return nil, nil, err
	}
	gate := s.labels[gateLabel]
	for _, item := range listed.Items {
		for _, name := range item.Names {
			containers = append(containers, strings.TrimPrefix(name, "/"))
		}
		if item.Labels[gateLabel] != gate {
			err = errors.Join(err, fmt.Errorf("container %v carries run label %q, want %q", item.Names, item.Labels[gateLabel], gate))
		}
	}
	found, listErr := s.engine.NetworkList(ctx, client.NetworkListOptions{Filters: filters})
	if listErr != nil {
		return nil, nil, listErr
	}
	for _, item := range found.Items {
		networks = append(networks, item.Name)
		if item.Labels[gateLabel] != gate {
			err = errors.Join(err, fmt.Errorf("network %s carries run label %q, want %q", item.Name, item.Labels[gateLabel], gate))
		}
	}
	slices.Sort(containers)
	slices.Sort(networks)
	return containers, networks, err
}

// leftovers fails the test for each container or network of the stack that outlived the stack's cleanup, which a failed
// or skipped removal leaves, and removes it.
func (s *fullStack) leftovers() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	containers, networks, err := s.resources(ctx)
	if err != nil {
		s.t.Errorf("the stack's resources: %v", err)
	}
	for _, name := range containers {
		s.t.Errorf("the stack's container %s outlived its cleanup", name)
		if err := removeStackContainer(ctx, s.engine, name); err != nil {
			s.t.Errorf("the stack's leftover container: %v", err)
		}
	}
	for _, name := range networks {
		s.t.Errorf("the stack's network %s outlived its cleanup", name)
		if _, err := s.engine.NetworkRemove(ctx, name, client.NetworkRemoveOptions{}); err != nil && !errdefs.IsNotFound(err) {
			s.t.Errorf("remove the network %s: %v", name, err)
		}
	}
}

// stopRole stops a role the way its unit does, with SIGTERM, and removes its container.
func (s *fullStack) stopRole(role string) {
	s.t.Helper()
	s.docker("stop", "--timeout", "10", s.container(role))
	s.docker("rm", s.container(role))
}

func (s *fullStack) pauseWorker() func() {
	s.t.Helper()
	return s.pauseRole("worker")
}

func (s *fullStack) pauseRole(role string) func() {
	s.t.Helper()
	_, err := s.engine.ContainerPause(s.ctx, s.container(role), client.ContainerPauseOptions{})
	require(s.t, err)
	paused := true
	resume := func() {
		if paused {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 10*time.Second)
			defer cancel()
			_, err := s.engine.ContainerUnpause(ctx, s.container(role), client.ContainerUnpauseOptions{})
			require(s.t, err)
			paused = false
		}
	}
	s.t.Cleanup(resume)
	return resume
}

// restartRole starts a stopped role again with the files and arguments of its first start.
func (s *fullStack) restartRole(role string) {
	s.t.Helper()
	s.docker(s.commands[role]...)
}

// Running reports whether a role's process is alive.
func (s *fullStack) running(role string) bool {
	_, err := execargv.RunProductFixtureDocker(s.ctx, "exec", s.container(role), "/bin/true")
	return err == nil
}

// Logs returns everything a role wrote.
func (s *fullStack) logs(role string) []byte {
	s.t.Helper()
	return s.docker("logs", s.container(role))
}

// Wait polls a condition until it holds. It fails at once when the named role's process is gone and after the ready
// timeout otherwise; role may be empty when the condition depends on no single role.
func (s *fullStack) wait(what, role string, done func() bool) {
	s.t.Helper()
	deadline := time.NewTimer(readyTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for polls := 1; !done(); polls++ {
		if role != "" && polls%10 == 0 && !s.running(role) {
			s.t.Fatalf("waiting for %s: the %s role stopped: %s", what, role, redacted(s.logs(role)))
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			s.t.Fatalf("waiting for %s: not reached in %s", what, readyTimeout)
		case <-s.ctx.Done():
			s.t.Fatalf("waiting for %s: %v", what, s.ctx.Err())
		}
	}
}

// Plan asks for a change plan as the owner and requires that it was created.
func (s *fullStack) plan(t *testing.T, path string, body any) apiReply {
	t.Helper()
	reply := s.api.call(t, http.MethodPost, path, s.owner.session, body, idempotent())
	decode(t, reply, http.StatusCreated, "plan", nil)
	return reply
}

// Apply applies a plan once as the owner, bound to the digest the plan reply carried.
func (s *fullStack) apply(t *testing.T, plan apiReply) apiReply {
	t.Helper()
	var created struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	decode(t, plan, http.StatusCreated, "plan", &created)
	headers := idempotent()
	headers["If-Match"] = plan.etag
	return s.api.call(t, http.MethodPost, "/api/v1/change-plans/"+created.Metadata.UID+"/apply", s.owner.session, map[string]any{}, headers)
}

// TestStackServesTheOwner checks the fixture the runtime suites share: the four roles run from the shipped binary
// under the database logins the installation's database preparation created for each, in the role network that
// reaches the lab and nothing else, and the owner the local operator approved changes the installation over REST.
// Every container and network of the stack carries the stack's label and the runner's, by which the stack's cleanup
// and the runner's residue check find what is left.
func TestStackServesTheOwner(t *testing.T) {
	s := startFullStack(t)
	roles := []string{"signer", "worker", "gateway", "api"}
	for _, role := range roles {
		if !s.running(role) {
			t.Errorf("the %s role is not running", role)
		}
		if s.sessions(role) == 0 {
			t.Errorf("the %s role holds no session of the database login prepared for it", role)
		}
	}
	containers, networks, err := s.resources(s.ctx)
	require(t, err)
	want := []string{s.container("api"), s.container("gateway"), s.container(roleNetworkRole), s.container("signer"), s.container("worker")}
	if !slices.Equal(containers, want) || !slices.Equal(networks, []string{s.lab.name}) {
		t.Errorf("the stack's labelled resources: containers %v, networks %v; want %v and %s", containers, networks, want, s.lab.name)
	}
	projects := "/api/v1/organizations/" + s.org + "/projects"
	decode(t, s.apply(t, s.plan(t, projects+"/plan", map[string]any{"name": "stack-smoke", "baseGeneration": 0})),
		http.StatusAccepted, "apply the project plan", nil)
	var listed struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	decode(t, s.api.call(t, http.MethodGet, projects, s.owner.session, nil, nil), http.StatusOK, "list projects", &listed)
	found := false
	for _, item := range listed.Items {
		found = found || item.Metadata.Name == "stack-smoke"
	}
	if !found {
		t.Errorf("the applied project is not listed: %+v", listed.Items)
	}
	for _, role := range roles {
		logs := s.logs(role)
		for _, secret := range s.owner.secrets() {
			if bytes.Contains(logs, secret) {
				t.Errorf("the %s role logged an owner credential", role)
			}
		}
	}
}
