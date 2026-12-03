package secrets

import (
	"bytes"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRegistryPullCredentialLifetime(t *testing.T) {
	s := testStore(t, "registry-pull")
	value := secretvalue.New([]byte("fixture:pull-secret"))
	defer value.Destroy()
	intent := ports.SecretStageIntent{Plan: s.rows.intent.Plan, Stage: s.rows.intent.Value, Version: s.rows.promote.Version}
	intent.Plan.Scope.ProjectID, intent.Plan.Scope.EnvironmentID = work.ID{}, work.ID{}
	sealed := checked(SealApprovedVersionStage(s.writer.keys, s.writer.mac, intent, value))

	var borrowed secretvalue.Value
	var snapshot []byte
	use := func(opened secretvalue.Value) error {
		borrowed = opened
		return opened.Reveal(func(raw []byte) error {
			snapshot = raw
			if !bytes.Equal(raw, []byte("fixture:pull-secret")) {
				t.Error("unexpected credential bytes at the approved sink")
			}
			return ErrSink
		})
	}
	scope := intent.Plan.Scope
	wantError(t, s.worker.keys.WithRegistryPull(scope, intent.Version, sealed.Payload, use), ErrSink)
	wantError(t, borrowed.Reveal(func([]byte) error { return nil }), secretvalue.ErrUnavailable)
	if len(snapshot) == 0 || len(bytes.Trim(snapshot, "\x00")) != 0 {
		t.Fatal("credential snapshot was not cleared")
	}
	wantError(t, s.writer.keys.WithRegistryPull(scope, intent.Version, sealed.Payload, use), ErrOpen)
	scope.OrganizationID = work.ID{99}
	wantError(t, s.worker.keys.WithRegistryPull(scope, intent.Version, sealed.Payload, use), ErrOpen)
}
