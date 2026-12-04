package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type BackupResourceQuery struct {
	Scope            TenantScope
	ID, Before       ID
	AsOf, BeforeTime time.Time
	Limit            int32
}

type BackupResourceMeta struct {
	ID               ID
	Name             string
	Generation       int64
	Created, Updated time.Time
}

func (r BackupResourceMeta) CursorPosition() (ID, time.Time) { return r.ID, r.Created }

type BackupRecord struct {
	BackupResourceMeta
	Policy              ID
	Phase               string
	ArtifactDigest      *work.Digest
	Completed, Verified *time.Time
}

type BackupDestinationRecord struct {
	BackupResourceMeta
	Bucket, Prefix string
	Checked        *time.Time
}

type BackupPolicyRecord struct {
	BackupResourceMeta
	Destination   ID
	Schedule      string
	RetentionDays int
	Evaluation    bool
}

type VolumeClaimRecord struct {
	BackupResourceMeta
	Server     ID
	AccessMode string
	SizeBytes  int64
}

type BackupReader interface {
	BackupScope(context.Context, Principal) (TenantScope, error)
	Backups(context.Context, BackupResourceQuery) ([]BackupRecord, error)
	BackupDestinations(context.Context, BackupResourceQuery) ([]BackupDestinationRecord, error)
	BackupPolicies(context.Context, BackupResourceQuery) ([]BackupPolicyRecord, error)
	VolumeClaims(context.Context, BackupResourceQuery) ([]VolumeClaimRecord, error)
}

// BackupProbe identifies a single authorized configuration. It carries no credential data.
type BackupProbe struct {
	Organization, Destination ID
	Subject                   SubjectID
	Request                   RequestID
	Generation                int64
}

func (p BackupProbe) Valid() bool {
	return p.Organization != (ID{}) && p.Destination != (ID{}) && p.Subject != (SubjectID{}) &&
		p.Request != (RequestID{}) && p.Generation > 0
}

type BackupProbeResult struct {
	CheckedAt time.Time
	Reachable bool
}

type BackupDestinationVerifier func(context.Context, BackupProbe) (BackupProbeResult, error)

// BackupArchiveRequest binds a local execution grant to a reviewed destination and artifact.
type BackupArchiveRequest struct {
	Installation, Organization, Operation, Destination, Credential ID
	CredentialProof                                                Digest
	Artifact, Manifest                                             Digest
}

func (r BackupArchiveRequest) Valid() bool {
	return r.Installation != (ID{}) && r.Organization != (ID{}) && r.Operation != (ID{}) &&
		r.Destination != (ID{}) && r.Credential != (ID{}) && r.CredentialProof != (Digest{}) &&
		(r.Artifact == (Digest{})) == (r.Manifest == (Digest{}))
}

type BackupDatabaseEvidence struct {
	Catalog           Digest
	Rows              Digest
	CheckpointSigning *BackupCheckpointKey `json:"-"`
}

type BackupCheckpointKey struct {
	Installation ID
	Generation   work.Generation
	Public       []byte
}

type BackupArchiveResult struct {
	Artifact, Manifest Digest
}

type BackupArchiveExecutor func(context.Context, BackupArchiveRequest) (BackupArchiveResult, error)
