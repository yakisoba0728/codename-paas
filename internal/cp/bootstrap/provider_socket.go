package bootstrap

import (
	"context"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func configuredProviderMaterial(store *postgres.Store, installation ports.ID, agreement *recipientAgreement) (*ProviderMaterialSocket, error) {
	path := os.Getenv("CODENAME_PROVIDER_MATERIAL_SOCKET")
	peer := os.Getenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID")
	if path == "" && peer == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	if agreement == nil || path == "" || err != nil || uid == 0 {
		return nil, errAPIConfiguration
	}
	intake := recipientMaterialIntake{store: store, installation: installation, agreement: agreement}
	return &ProviderMaterialSocket{Path: path, WorkerUID: uint32(uid), Intake: intake}, nil
}

type recipientMaterialIntake struct {
	store        *postgres.Store
	installation ports.ID
	agreement    *recipientAgreement
}

func (i recipientMaterialIntake) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	purpose := payload.Version.Purpose
	if purpose != "connector" && purpose != "tailnet-join" {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	keys, _, err := i.agreement.forPurpose(ctx, purpose)
	if err != nil {
		return ports.SecretVersionRef{}, err
	}
	intake := postgres.ProviderIntake{Store: i.store, Installation: i.installation, ActiveKey: keys.CheckIssuedKey}
	return intake.AcceptIssued(ctx, step, payload)
}

func configuredTailnetClaims() (ports.TailnetJoinRedeemer, error) {
	path, uid := os.Getenv("CODENAME_TAILNET_CLAIM_SOCKET"), os.Getenv("CODENAME_TAILNET_CLAIM_WORKER_UID")
	if path == "" && uid == "" {
		return nil, nil
	}
	peer, err := strconv.ParseUint(uid, 10, 32)
	if path == "" || err != nil || peer == 0 {
		return nil, errAPIConfiguration
	}
	return cpipc.TailnetJoinClient(cpipc.Endpoint{Path: path, PeerUID: uint32(peer)})
}

func (i recipientMaterialIntake) FinalizeTunnel(ctx context.Context, org ports.ID, operation model.OperationID) error {
	return (postgres.ProviderIntake{Store: i.store, Installation: i.installation}).FinalizeTunnel(ctx, org, operation)
}

func (i recipientMaterialIntake) ActivateProviderAccount(ctx context.Context, step ports.ApprovedStepRef, evidence ports.ProviderAccountEvidence) error {
	return (postgres.ProviderIntake{Store: i.store, Installation: i.installation}).ActivateProviderAccount(ctx, step, evidence)
}
