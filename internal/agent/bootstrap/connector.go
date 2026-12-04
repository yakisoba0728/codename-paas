package bootstrap

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const connectorTokenCommand = "connector-token-file"

type EdgeConnectorConfig struct {
	Group            work.ID `json:"groupId"`
	Server           work.ID `json:"serverId"`
	Network          string  `json:"network"`
	TokenDirectory   string  `json:"tokenDirectory"`
	SealingKeyFile   string  `json:"sealingKeyFile"`
	SealingPublicKey string  `json:"sealingPublicKey"`
}

type edgeConnector struct {
	target       runtime.TargetRef
	installation work.ID
	group        work.ID
	provisioned  sealingKeyFile
	key          secretfiles.ConnectorKey
	apply        func(context.Context, runtime.VerifiedEnvelope, workcodec.TunnelConnectorAction, secretvalue.Value) ([]runtime.TunnelConnectorObservation, error)
}

func (e *edgeConnector) withSealingKey(scalar []byte) (*edgeConnector, error) {
	public, identity, err := e.provisioned.current(scalar)
	if err != nil {
		return nil, err
	}
	defer identity.Destroy()
	bound := *e
	if err := identity.Reveal(func(encoded []byte) error {
		var parseErr error
		bound.key, parseErr = secretfiles.ParseConnectorKey(public, encoded)
		return parseErr
	}); err != nil {
		return nil, errcode.AGENT001
	}
	return &bound, nil
}

type sealingKeyFile struct {
	file, public string
}

// current falls back to the provisioned file for legacy sessions without enrollment state.
func (p sealingKeyFile) current(scalar []byte) ([32]byte, secretvalue.Value, error) {
	if scalar != nil {
		identity, public, err := secretfiles.ScalarIdentity(scalar)
		if err != nil {
			return [32]byte{}, secretvalue.Value{}, errcode.AGENT001
		}
		return public, identity, nil
	}
	public, err := hex.DecodeString(p.public)
	if err != nil || len(public) != 32 || p.file == "" {
		return [32]byte{}, secretvalue.Value{}, errcode.AGENT001
	}
	raw, err := config.ReadPrivate(p.file)
	if err != nil {
		return [32]byte{}, secretvalue.Value{}, errcode.AGENT001
	}
	defer clear(raw)
	return [32]byte(public), secretvalue.New(raw), nil
}

var errProvisionedKeyRetirement = errors.New("previous provisioned sealing key requires removal")

func (p sealingKeyFile) retire() error {
	if p.file == "" {
		return nil
	}
	path, name := filepath.Split(p.file)
	root, err := os.OpenRoot(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errProvisionedKeyRetirement
	}
	defer func() { _ = root.Close() }()
	file, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !file.Mode().IsRegular() || !validate.OwnedByUser(file) {
		return errProvisionedKeyRetirement
	}
	dir, err := root.Open(".")
	if err != nil {
		return errProvisionedKeyRetirement
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil || !validate.OwnerIs(info, uint32(os.Geteuid())) || info.Mode().Perm()&0o022 != 0 {
		return errProvisionedKeyRetirement
	}
	public, material, err := p.current(nil)
	if err != nil {
		return errProvisionedKeyRetirement
	}
	defer material.Destroy()
	if err := material.Reveal(func(raw []byte) error {
		_, err := secretfiles.ParseConnectorKey(public, raw)
		return err
	}); err != nil {
		return errProvisionedKeyRetirement
	}
	current, err := root.Lstat(name)
	if err != nil || !os.SameFile(file, current) || root.Remove(name) != nil || dir.Sync() != nil {
		return errProvisionedKeyRetirement
	}
	return nil
}

func (e edgeConnector) bind(ctx context.Context, wire *workcodec.SignedEnvelope, verify func(context.Context, string, []byte, []byte) error) (runtime.VerifiedEnvelope, error) {
	binder := executor.TunnelConnectorBinder{Target: e.target, Installation: e.installation, Verify: verify}
	verified, err := binder.Bind(ctx, wire)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	action, ok := verified.Action().(workcodec.TunnelConnectorAction)
	if !ok || action.Group != e.group {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	return verified, nil
}

type edgeConnectorRuntime struct {
	runtime.RuntimeExecutor
	connector edgeConnector
}

func (e edgeConnectorRuntime) Apply(ctx context.Context, verified runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	action, ok := verified.Action().(workcodec.TunnelConnectorAction)
	if !ok {
		return e.RuntimeExecutor.Apply(ctx, verified)
	}
	return e.connector.execute(ctx, verified, action)
}

func (e edgeConnector) execute(ctx context.Context, verified runtime.VerifiedEnvelope, action workcodec.TunnelConnectorAction) (runtime.Receipt, error) {
	var observations []runtime.TunnelConnectorObservation
	var err error
	if action.Kind() == work.ActionRetireTunnelConnector {
		_, err = e.apply(ctx, verified, action, secretvalue.Value{})
	} else {
		sealed, key, header, bindingErr := action.Delivery(verified)
		if bindingErr != nil {
			return runtime.Receipt{}, bindingErr
		}
		err = e.key.WithToken(sealed, key, header, func(token secretvalue.Value) error {
			if err := checkTunnelToken(token, action.Remote); err != nil {
				return err
			}
			var err error
			observations, err = e.apply(ctx, verified, action, token)
			return err
		})
	}
	if err != nil {
		return runtime.Receipt{}, err
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: action.Resource(), TunnelConnectors: observations}, nil
}

func checkTunnelToken(token secretvalue.Value, remote work.ID) error {
	return token.Reveal(func(encoded []byte) error {
		raw, err := base64.StdEncoding.AppendDecode(nil, encoded)
		defer clear(raw)
		var claims struct {
			Tunnel string `json:"t"`
		}
		if err != nil || json.Unmarshal(raw, &claims) != nil || claims.Tunnel != remote.String() {
			return errcode.SECRET001
		}
		return nil
	})
}

func bindConnectorWork(runner *executor.Executor, connector *edgeConnector, verify func(context.Context, string, []byte, []byte) error) {
	bind := runner.Bind
	runner.Bind = func(ctx context.Context, wire *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
		if wire.GetInput().GetEnsureTunnelConnector() != nil || wire.GetInput().GetRetireTunnelConnector() != nil {
			return connector.bind(ctx, wire, verify)
		}
		return bind(ctx, wire)
	}
	runner.Runtime = edgeConnectorRuntime{RuntimeExecutor: runner.Runtime, connector: *connector}
}

func advertiseConnector(actions map[work.ActionKind]workcodec.ActionRequirement, compatibility *workcodec.Compatibility) {
	requirement := workcodec.TunnelConnectorRequirement()
	actions[work.ActionEnsureTunnelConnector] = requirement
	actions[work.ActionRetireTunnelConnector] = requirement
	compatibility.Capabilities = append(compatibility.Capabilities, requirement.Capability)
}

func (e edgeConnector) reconnect(local interface {
	CheckConnectorFence(context.Context, *workcodec.SignedEnvelope) error
}, verify func(context.Context, string, []byte, []byte) error) func(context.Context, *workcodec.SignedEnvelope) error {
	return func(ctx context.Context, wire *workcodec.SignedEnvelope) error {
		verified, err := e.bind(ctx, wire, verify)
		if err != nil {
			return err
		}
		if err := local.CheckConnectorFence(ctx, wire); err != nil {
			return err
		}
		action, ok := verified.Action().(workcodec.TunnelConnectorAction)
		if !ok || action.Session == (work.ID{}) || action.Kind() != work.ActionEnsureTunnelConnector {
			return workcodec.ErrWorkDenied
		}
		_, err = e.execute(ctx, verified, action)
		return err
	}
}
