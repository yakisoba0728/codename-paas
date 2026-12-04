//go:build integration

package routing_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/testcontainers/testcontainers-go"
)

type routePKI struct {
	work         ed25519.PrivateKey
	root         []byte
	pool         *x509.CertPool
	server, node tls.Certificate
}

func routeCertificates(t *testing.T) routePKI {
	t.Helper()
	workPublic, signing, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	if len(workPublic) != ed25519.PublicKeySize {
		t.Fatal("작업 서명 키를 만들 수 없습니다.")
	}
	caPublic, caKey, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, caPublic, caKey)
	check(t, err)
	parsed, err := x509.ParseCertificate(ca)
	check(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	server := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	nodePublic, nodeKey, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	issuer, err := pki.New(ca, caKey)
	check(t, err)
	cert, _, err := issuer.Issue(ports.PeerIdentity{
		InstallationID: routeID(edgeInstall), OrganizationID: routeID(edgeOrg), AgentID: routeID(edgeAgent), TargetID: routeID(edgeTarget),
	}, 1, 1, [32]byte(nodePublic), now.Add(-30*time.Second), now.Add(30*time.Minute))
	check(t, err)
	chain, err := x509.ParseCertificates(cert.ChainDER)
	check(t, err)
	node := tls.Certificate{Certificate: [][]byte{chain[0].Raw, chain[1].Raw}, PrivateKey: nodeKey, Leaf: chain[0]}
	return routePKI{signing, ca, pool, issueRouteCertificate(t, parsed, caKey, server), node}
}

func issueRouteCertificate(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, source *x509.Certificate) tls.Certificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	der, err := x509.CreateCertificate(rand.Reader, source, ca, public, caKey)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

const edgeLogEpoch = "00000000-0000-4000-8000-0000000000e6"

type routeAgentProxy struct {
	directory, listener, management string
}

func (l *lab) startEdgeAgent(address string, edge, tunnel routeAgentProxy, backend string, keys routePKI, issuer []byte) string {
	t := l.t
	t.Helper()
	dir := t.TempDir()
	binary := os.Getenv("CN_R5B_AGENT_BINARY")
	if binary == "" {
		t.Fatal("라우트 시험에서 빌드한 에이전트 바이너리가 필요합니다.")
	}
	runtime := writeRouteAgentConfig(t, dir, edge, tunnel, backend)
	logDirectory := filepath.Join(dir, "logs")

	registration := writeRouteAgentSession(t, dir, keys, issuer)
	agent := l.container("route-agent", "", testkit.OCIImage, []string{"--gateway", "https://" + address}, func(r *testcontainers.ContainerRequest) {
		r.Networks = nil
		r.Entrypoint = []string{"/agent"}
		r.User = strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
		r.Env = map[string]string{
			"CODENAME_AGENT_RUNTIME_CONFIG_JSON": runtime, "CODENAME_AGENT_EDGE_SESSION_FILE": registration,
			"SSL_CERT_FILE": filepath.Join(dir, "acme-ca.pem"),
		}
		r.HostConfigModifier = func(c *container.HostConfig) {
			c.NetworkMode = "host"
			c.Mounts = []mount.Mount{
				{Type: mount.TypeBind, Source: binary, Target: "/agent", ReadOnly: true},
				{Type: mount.TypeBind, Source: dir, Target: dir},
				{Type: mount.TypeBind, Source: edge.directory, Target: edge.directory},
				{Type: mount.TypeBind, Source: tunnel.directory, Target: tunnel.directory},
			}
		}
	})
	l.agent = agent
	t.Cleanup(func() {
		if t.Failed() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			raw, _ := edgeLogs(ctx, agent)
			t.Logf("에이전트 로그: %s", raw)
		}
	})
	return logDirectory
}

func writeRouteAgentConfig(t *testing.T, dir string, edge, tunnel routeAgentProxy, backend string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"role": "edge", "runtime": "docker", "installationId": edgeInstall, "targetId": edgeTarget, "agentId": edgeAgent,
		"journalPath": filepath.Join(dir, "journal.db"), "edge": map[string]any{
			"directory": edge.directory, "listener": edge.listener, "traefikApi": edge.management, "entryPoint": "public", "acmeResolver": "pebble", "probeTimeoutSeconds": 12,
			"peers":  []string{net.JoinHostPort(backend, strconv.Itoa(goodRoutePort)), net.JoinHostPort(backend, strconv.Itoa(badRoutePort))},
			"tunnel": map[string]string{"directory": tunnel.directory, "listener": tunnel.listener, "traefikApi": tunnel.management, "entryPoint": "tunnel"},
		},
	})
	check(t, err)
	return string(data)
}

func writeRouteAgentSession(t *testing.T, dir string, keys routePKI, issuer []byte) string {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(keys.node.PrivateKey)
	check(t, err)
	writeConfig(t, dir, "key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	writeConfig(t, dir, "node.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.node.Certificate[0]})))
	writeConfig(t, dir, "root.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.root})))
	writeConfig(t, dir, "acme-ca.pem", string(issuer))
	fingerprint := sha256.Sum256(keys.root)
	data, err := json.Marshal(map[string]any{
		"installationId": edgeInstall, "organizationId": edgeOrg, "agentId": edgeAgent, "targetId": edgeTarget,
		"enrollmentGeneration": 1, "trustGeneration": 1, "agentVersion": "0.3.0", "nodeKeyId": nodeKey, "workKeyId": edgeKey,
		"workPublicKey": hex.EncodeToString(keys.work.Public().(ed25519.PublicKey)), "gatewayCAFingerprint": hex.EncodeToString(fingerprint[:]),
		"certificateFile": filepath.Join(dir, "node.pem"), "privateKeyFile": filepath.Join(dir, "key.pem"), "gatewayCAFile": filepath.Join(dir, "root.pem"),
		"logSources": []map[string]any{{"epoch": edgeLogEpoch, "application": edgeApp, "service": edgeService, "kind": "runtime",
			"directory": filepath.Join(dir, "logs"), "maxBytes": 64 * 1024,
			"localSocket": filepath.Join(dir, "logs", "input.sock")}},
	})
	check(t, err)
	writeConfig(t, dir, "session.json", string(data))
	return filepath.Join(dir, "session.json")
}
