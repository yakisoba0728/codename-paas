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
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/agent/spool"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const sessionConfigEnv = "CODENAME_AGENT_SESSION_CONFIG"

type sessionConfig struct {
	Role                 string
	Identity             string
	Certificate          string
	CA                   string
	CAFingerprint        string
	Journal              string
	InstallationID       work.ID
	OrganizationID       work.ID
	AgentID              work.ID
	TargetID             work.ID
	EnrollmentGeneration uint64
	TrustGeneration      uint64
	SigningKeyID         string
	SigningPublicKey     string
	EnrollmentAddress    string
	ReturnDirectory      string
	LogSpool             *logSpoolConfig
}

func runConfiguredSession(ctx context.Context, gateway, path string, runtime runtime.RuntimeExecutor) error {
	raw, err := config.ReadPrivate(path)
	if err != nil {
		return errcode.AGENT001
	}
	var cfg sessionConfig
	if json.Unmarshal(raw, &cfg, json.RejectUnknownMembers(true)) != nil || !cfg.valid() || !cfg.workloadRole() || runtime == nil {
		return errcode.AGENT001
	}
	source, err := cfg.LogSpool.open()
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	if source != nil {
		defer func() { _ = source.Close() }()
	}
	j, err := journal.Open(ctx, cfg.Journal, cfg.AgentID.String())
	if err != nil {
		return errcode.AGENT002
	}
	defer func() { _ = j.Close() }()
	for ctx.Err() == nil {
		err := cfg.connect(ctx, gateway, j, runtime, source)
		if errors.Is(err, session.ErrDiverged) || errors.Is(err, errcode.AGENT001) {
			return err
		}
		retry := time.Second
		if errors.Is(err, errReturnPending) {
			retry = 5 * time.Second
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return nil
}

func (c sessionConfig) connect(ctx context.Context, gateway string, j *journal.Journal, rt runtime.RuntimeExecutor, logSource *spool.Spool) error {
	node, err := c.credentials(ctx)
	if err != nil {
		return err
	}
	defer clear(node.sealingKey)
	c, cert, private := node.config, node.certificate, node.identity
	pulls, err := newImagePullRuntime(rt, secretfiles.Identity{
		InstallationID: c.InstallationID, OrganizationID: c.OrganizationID, AgentID: c.AgentID,
		EnrollmentGeneration: work.Generation(c.EnrollmentGeneration),
	}, c.ReturnDirectory, node.sealingKey)
	if err != nil {
		return err
	}
	if pulls != nil {
		defer pulls.release()
		rt = pulls
	}
	return runRenewingSession(ctx, cert, func(ctx context.Context, cert tls.Certificate, replacement bool,
		ready func(context.Context) error, next chan<- tls.Certificate) error {
		client, err := c.client(gateway, cert)
		if err != nil {
			return errcode.New(errcode.AGENT001, err)
		}
		defer client.CloseIdleConnections()
		ready, release := pulls.sessionScope(ready)
		defer release()
		stream := c.session(client, j, rt, private)
		if pulls != nil {
			stream.Actions[work.ActionDeliverSecret] = workcodec.ActionRequirement{Version: "0.1.0"}
		}
		stream.Ready, stream.Renewals = ready, c.renewals(ctx, cert, next)
		stream.RequireWorkLease = replacement
		stream.Reports = (runtimeReportSource{journal: j, executor: rt,
			target: work.TargetRef{Kind: work.RuntimeDocker, TargetID: c.TargetID, AgentID: c.AgentID}}).start(ctx)
		if logSource != nil {
			stream.ReplayLogs = (LogReplay{Client: client, Source: logSource}).ReplayGrant
		}
		return stream.Run(ctx)
	})
}

func (c sessionConfig) valid() bool {
	return c.scoped() && c.AgentID != (work.ID{}) && c.EnrollmentGeneration != 0
}

// scoped holds for the installation scope and trust anchors that exist before the node is enrolled.
func (c sessionConfig) scoped() bool {
	key, err := hex.DecodeString(c.SigningPublicKey)
	return (c.EnrollmentAddress == "") == (c.ReturnDirectory == "") && err == nil && len(key) == ed25519.PublicKeySize && c.SigningKeyID != "" &&
		c.InstallationID != (work.ID{}) && c.OrganizationID != (work.ID{}) && c.TargetID != (work.ID{}) && c.TrustGeneration != 0
}

func (c sessionConfig) pinnedCA() (*x509.Certificate, [sha256.Size]byte, error) {
	body, err := config.ReadPublic(c.CA)
	if err != nil {
		return nil, [sha256.Size]byte{}, errcode.AGENT001
	}
	block, tail := pem.Decode(body)
	fingerprint, hexErr := hex.DecodeString(c.CAFingerprint)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(tail)) != "" ||
		hexErr != nil || len(fingerprint) != sha256.Size {
		return nil, [sha256.Size]byte{}, errcode.AGENT001
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, [sha256.Size]byte{}, errcode.AGENT001
	}
	return root, [sha256.Size]byte(fingerprint), nil
}

func (c sessionConfig) client(address string, identity tls.Certificate) (*agentwire.Client, error) {
	root, fingerprint, err := c.pinnedCA()
	if err != nil {
		return nil, err
	}
	return agentwire.NewClient(strings.TrimSuffix(address, "/"), root, fingerprint, identity)
}

func (c sessionConfig) session(client *agentwire.Client, j *journal.Journal, rt runtime.RuntimeExecutor, key ed25519.PrivateKey) session.Session {
	public, _ := hex.DecodeString(c.SigningPublicKey)
	keyID := sha256.Sum256(key.Public().(ed25519.PublicKey))
	verify := func(_ context.Context, id string, body, signature []byte) error {
		if id != c.SigningKeyID || !ed25519.Verify(public, body, signature) {
			return session.ErrAuthority
		}
		return nil
	}
	binder := executor.DockerRevisionBinder{
		Target:       work.TargetRef{Kind: work.RuntimeDocker, TargetID: c.TargetID, AgentID: c.AgentID},
		Installation: c.InstallationID, LegacyApplicationResource: true,
		Verify: verify,
	}
	return session.Session{
		Client: client, Journal: j, KeyID: hex.EncodeToString(keyID[:]), Verify: verify,
		Sign: func(_ context.Context, body []byte) ([]byte, error) { return ed25519.Sign(key, body), nil },
		Identity: &workcodec.Hello{
			InstallationId: c.InstallationID.String(), OrgId: c.OrganizationID.String(), AgentId: c.AgentID.String(),
			TargetId: c.TargetID.String(), TargetKind: workcodec.ServerTarget, Roles: []workcodec.AgentRole{workcodec.WorkloadRole},
			EnrollmentGeneration: c.EnrollmentGeneration, TrustGeneration: c.TrustGeneration,
		},
		Compatibility: workcodec.DockerCompatibility(), Actions: workcodec.DockerActions(),
		Executor: executor.Executor{Journal: j, Runtime: rt, Bind: func(ctx context.Context, envelope *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
			if revision := envelope.GetInput().GetEnsureRevision(); revision != nil && !supportedDockerRevision(revision) {
				return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
			}
			return binder.Bind(ctx, envelope)
		}},
	}
}

func supportedDockerRevision(revision *workcodec.DockerRevision) bool {
	settings := revision.GetSettings()
	ports := revision.GetPorts()
	return revision.GetSlot() != 0 && len(ports) == 1 && ports[0].GetProtocol() == "tcp" &&
		(settings == nil || workcodec.Equal(settings, &workcodec.WorkloadSettings{}))
}
