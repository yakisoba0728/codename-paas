package secretfiles

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type BuildMaterial struct {
	Generation      work.Generation
	KeyID           work.Digest
	Secret, Version work.ID
	Purpose         string
	Sealed          []byte
}

func (n *Node) OpenBuildMaterial(ctx context.Context, verified runtime.VerifiedEnvelope,
	m BuildMaterial, encode BindingEncoder, use func([]byte) error) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	key, target, action := verified.Key(), verified.Target(), verified.Action()
	if action == nil || action.Kind() != work.ActionDeliverSecret || encode == nil || use == nil || n.key == nil || m.Generation != n.identity.EnrollmentGeneration ||
		m.KeyID != n.keyID || target.AgentID != n.identity.AgentID || key.InstallationID != n.identity.InstallationID ||
		key.OrganizationID != n.identity.OrganizationID {
		return ErrDelivery
	}
	header, err := encode(key, target.AgentID, m.Generation, m.KeyID, m.Secret, m.Version, m.Purpose)
	if err != nil || len(header) == 0 || len(header) > 1024 {
		return ErrDelivery
	}
	return withDeliveryValue(n.key, m.Sealed, header, maxValue, use)
}
