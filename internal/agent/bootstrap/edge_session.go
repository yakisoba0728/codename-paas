package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const edgeSessionConfigEnv = "CODENAME_AGENT_EDGE_SESSION_FILE"

type edgeSessionRegistration struct {
	Installation  work.ID            `json:"installationId"`
	Organization  work.ID            `json:"organizationId"`
	Agent         work.ID            `json:"agentId"`
	Target        work.ID            `json:"targetId"`
	Enrollment    uint64             `json:"enrollmentGeneration"`
	Trust         uint64             `json:"trustGeneration"`
	Version       string             `json:"agentVersion"`
	Certificate   string             `json:"certificateFile"`
	PrivateKey    string             `json:"privateKeyFile"`
	CABundle      string             `json:"gatewayCAFile"`
	CAFingerprint string             `json:"gatewayCAFingerprint"`
	NodeKeyID     string             `json:"nodeKeyId"`
	WorkKeyID     string             `json:"workKeyId"`
	WorkKey       string             `json:"workPublicKey"`
	LogSources    []sessionLogSource `json:"logSources,omitempty"`
}

func runEdgeSession(ctx context.Context, args []string, path string, components RuntimeComponents) error {
	if components.Journal == nil || components.Executor == nil {
		return session.ErrAuthority
	}
	data, err := readEdgeConfig(path)
	if err != nil {
		return err
	}
	var config edgeSessionRegistration
	if err := json.Unmarshal(data, &config, json.RejectUnknownMembers(true)); err != nil || !config.valid() {
		return session.ErrAuthority
	}
	edge, ok := components.Executor.(executor.EdgeRoutes)
	if !ok || edge.Target.TargetID != config.Target || edge.Target.AgentID != config.Agent {
		return session.ErrAuthority
	}
	flags := flag.NewFlagSet("edge-session", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	endpoint := flags.String("gateway", "", "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	client, key, err := config.openClient(strings.TrimSuffix(*endpoint, "/"))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	edgeSession, err := config.session(client, key, components)
	if err != nil {
		return err
	}
	logs, err := openSessionLogs(ctx, client, config.LogSources)
	if err != nil {
		return err
	}
	defer logs.close()
	if len(logs.replays) != 0 {
		edgeSession.ReplayLogs = logs.replay
	}
	reports := runtimeReportSource{components.Journal, components.Executor, edge.Target}
	for ctx.Err() == nil {
		run, cancel := context.WithCancel(ctx)
		edgeSession.Reports = reports.start(run)
		_ = edgeSession.Run(run)
		cancel()
		t := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
		case <-t.C:
		}
		t.Stop()
	}
	return nil
}

func readEdgeConfig(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, session.ErrAuthority
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, session.ErrAuthority
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, session.ErrAuthority
	}
	data, err := io.ReadAll(io.LimitReader(file, 8193))
	if err = errors.Join(err, file.Close()); err != nil || len(data) > 8192 {
		return nil, session.ErrAuthority
	}
	return data, nil
}

func (c edgeSessionRegistration) valid() bool {
	return c.Installation != (work.ID{}) && c.Organization != (work.ID{}) && c.Agent != (work.ID{}) &&
		c.Target != (work.ID{}) && c.Enrollment > 0 && c.Trust > 0 &&
		c.NodeKeyID != "" && c.WorkKeyID != "" && workcodec.EdgeRouteRequirement().Allows(c.Version, []string{workcodec.EdgeRouteCapability})
}

func (c edgeSessionRegistration) openClient(endpoint string) (*agentwire.Client, ed25519.PrivateKey, error) {
	caPEM, err := readEdgeConfig(c.CABundle)
	if err != nil {
		return nil, nil, session.ErrAuthority
	}
	ca, rest := pem.Decode(caPEM)
	if ca == nil || len(strings.TrimSpace(string(rest))) != 0 || ca.Type != "CERTIFICATE" {
		return nil, nil, session.ErrAuthority
	}
	root, err := x509.ParseCertificate(ca.Bytes)
	fingerprint := sha256.Sum256(ca.Bytes)
	if err != nil || c.CAFingerprint != hex.EncodeToString(fingerprint[:]) {
		return nil, nil, session.ErrAuthority
	}
	identity, err := tls.LoadX509KeyPair(c.Certificate, c.PrivateKey)
	if err != nil {
		return nil, nil, session.ErrAuthority
	}
	key, ok := identity.PrivateKey.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, session.ErrAuthority
	}
	client, err := agentwire.NewClient(endpoint, root, fingerprint, identity)
	return client, key, err
}

func (c edgeSessionRegistration) session(client *agentwire.Client, key ed25519.PrivateKey, components RuntimeComponents) (session.Session, error) {
	pub, err := hex.DecodeString(c.WorkKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return session.Session{}, session.ErrAuthority
	}
	engine := executor.Executor{Journal: components.Journal, Runtime: components.Executor,
		Bind: func(_ context.Context, w *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
			return workcodec.BindEdgeRoute(w)
		}}
	runner := session.Session{
		Client: client, Journal: components.Journal, Executor: engine,
		Identity: workcodec.EdgeHello(c.Installation, c.Organization, c.Agent, c.Target, c.Enrollment, c.Trust),
		Compatibility: agentwire.Compatibility{Version: c.Version, MinProtocol: 1, Protocol: 1, JournalSchema: 1,
			Capabilities: []string{workcodec.EdgeRouteCapability}},
		Actions: map[work.ActionKind]agentwire.ActionRequirement{work.ActionApplyRoute: workcodec.EdgeRouteRequirement()},
		KeyID:   c.NodeKeyID,
		Sign: func(_ context.Context, body []byte) ([]byte, error) {
			return ed25519.Sign(key, body), nil
		},
		Verify: func(_ context.Context, keyID string, body, signature []byte) error {
			if keyID != c.WorkKeyID || !ed25519.Verify(ed25519.PublicKey(pub), body, signature) {
				return session.ErrAuthority
			}
			return nil
		},
	}
	if components.connector != nil {
		bindConnectorWork(&engine, components.connector, runner.Verify)
		advertiseConnector(runner.Actions, &runner.Compatibility)
		runner.ReconnectConnector = components.connector.reconnect(components.Journal, runner.Verify)
		runner.Executor = engine
	}
	return runner, nil
}
