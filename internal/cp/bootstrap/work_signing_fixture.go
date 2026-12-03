//go:build integration

package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// SignWorkFixture exercises the product signer against persisted approval and
// node evidence without starting its Unix socket.
func SignWorkFixture(ctx context.Context, store *postgres.Store, installation work.ID, keyID string,
	key signer.SigningKey, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	product, err := newApprovedSigner(workEvidenceStore{store: store, installation: installation, keyID: keyID}, key)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	return product.SignApprovedStep(ctx, ref)
}
