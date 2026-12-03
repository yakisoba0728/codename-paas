package cloudflare

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

// Rotation carries the same new tunnel secret across retries of an approved step.
type Rotation struct {
	Step     ports.ApprovedStepRef
	Previous ports.SecretVersionRef
	Secret   secretvalue.Value
	Accept   func(context.Context, ports.ApprovedStepRef, secretvalue.Value) (ports.SecretVersionRef, error)
}

func (t *Tunnel) Rotate(ctx context.Context, ref ports.ProviderTunnelRef, step ports.ApprovedStepRef) (ports.RotationEvidence, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rotation := t.rotation
	if step == (ports.ApprovedStepRef{}) || step != rotation.Step || rotation.Accept == nil ||
		rotation.Previous.SecretID == (ports.ID{}) || rotation.Previous.VersionID == (ports.ID{}) || rotation.Previous.Purpose != "connector" {
		return ports.RotationEvidence{}, errcode.PROVIDER001
	}
	token, err := t.replaceConnectorToken(ctx, ref, rotation.Secret)
	if err != nil {
		return ports.RotationEvidence{}, err
	}
	defer token.Destroy()

	current, err := rotation.Accept(ctx, step, token)
	if err != nil || current.SecretID != rotation.Previous.SecretID || current.Purpose != "connector" ||
		current.VersionID == (ports.ID{}) || current.VersionID == rotation.Previous.VersionID {
		return ports.RotationEvidence{}, &Failure{unknown: true, code: errcode.SECRET001}
	}
	return ports.RotationEvidence{Previous: rotation.Previous, Current: current}, nil
}

// ReissueConnector overwrites the previously issued secret and returns its replacement to the same approved sink.
func (t *Tunnel) ReissueConnector(ctx context.Context, ref ports.ProviderTunnelRef, accept func(secretvalue.Value) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if accept == nil {
		return errcode.SECRET001
	}
	var raw [32]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return errcode.SECRET001
	}
	next := secretvalue.New(raw[:])
	defer next.Destroy()
	token, err := t.replaceConnectorToken(ctx, ref, next)
	if err != nil {
		return err
	}
	defer token.Destroy()
	if err := accept(token); err != nil {
		return &Failure{unknown: true, code: errcode.SECRET001}
	}
	return nil
}

func (t *Tunnel) replaceConnectorToken(ctx context.Context, ref ports.ProviderTunnelRef, secret secretvalue.Value) (secretvalue.Value, error) {
	if err := t.requireLive(ctx, ref); err != nil {
		return secretvalue.Value{}, err
	}
	path := t.path() + "/" + string(ref)
	patchErr := t.rotateSecret(ctx, path, secret)
	if patchErr != nil && !unknown(patchErr) {
		return secretvalue.Value{}, patchErr
	}
	token, err := t.readConnectorToken(ctx, path)
	if err != nil {
		return secretvalue.Value{}, errors.Join(&Failure{unknown: true, code: errcode.TUN001}, patchErr, err)
	}
	if err := t.verifyConnectorToken(ref, token, &secret); err != nil {
		token.Destroy()
		return secretvalue.Value{}, errors.Join(&Failure{unknown: true, code: errcode.TUN001}, patchErr)
	}
	return token, nil
}

// WithConnectorToken passes provisioned connector material to its sealing sink.
func (t *Tunnel) WithConnectorToken(ctx context.Context, ref ports.ProviderTunnelRef, accept func(secretvalue.Value) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if accept == nil {
		return errcode.SECRET001
	}
	if err := t.requireLive(ctx, ref); err != nil {
		return err
	}
	token, err := t.readConnectorToken(ctx, t.path()+"/"+string(ref))
	if err != nil {
		return err
	}
	defer token.Destroy()
	if t.verifyConnectorToken(ref, token, nil) != nil {
		return errcode.SECRET001
	}
	if err := accept(token); err != nil {
		var uncertain interface{ OutcomeUnknown() bool }
		if errors.As(err, &uncertain) && uncertain.OutcomeUnknown() {
			return &Failure{unknown: true, code: errcode.SECRET001}
		}
		return errcode.SECRET001
	}
	return nil
}

func (t *Tunnel) verifyConnectorToken(ref ports.ProviderTunnelRef, token secretvalue.Value, expected *secretvalue.Value) error {
	return token.Reveal(func(encoded []byte) error {
		decoded, err := base64.StdEncoding.AppendDecode(nil, encoded)
		defer clear(decoded)
		var claims struct {
			Account string `json:"a"`
			Tunnel  string `json:"t"`
			Secret  []byte `json:"s"`
		}
		defer func() { clear(claims.Secret) }()
		if err != nil || json.Unmarshal(decoded, &claims) != nil || claims.Account != t.client.scope.AccountID ||
			claims.Tunnel != string(ref) || len(claims.Secret) < 32 {
			return errcode.SECRET001
		}
		if expected == nil {
			return nil
		}
		return expected.Reveal(func(raw []byte) error {
			if subtle.ConstantTimeCompare(raw, claims.Secret) != 1 {
				return errcode.SECRET001
			}
			return nil
		})
	})
}

func (t *Tunnel) rotateSecret(ctx context.Context, path string, secret secretvalue.Value) error {
	err := secret.Reveal(func(raw []byte) error {
		if len(raw) != 32 {
			return errcode.SECRET001
		}
		body := base64.StdEncoding.AppendEncode([]byte(`{"tunnel_secret":"`), raw)
		body = append(body, '"', '}')
		defer clear(body)
		return t.client.call(ctx, "PATCH", path, body, nil)
	})
	if errors.Is(err, secretvalue.ErrUnavailable) {
		return errcode.SECRET001
	}
	return err
}

func (t *Tunnel) readConnectorToken(ctx context.Context, path string) (secretvalue.Value, error) {
	var raw json.RawMessage
	defer func() { clear(raw) }()
	if err := t.client.call(ctx, "GET", path+"/token", nil, &raw); err != nil {
		return secretvalue.Value{}, err
	}
	token, ok := bytes.CutPrefix(raw, []byte{'"'})
	if !ok || len(token) < 2 || token[len(token)-1] != '"' || bytes.ContainsAny(token[:len(token)-1], "\\\" \r\n\t") {
		return secretvalue.Value{}, errcode.SECRET001
	}
	return secretvalue.New(token[:len(token)-1]), nil
}
