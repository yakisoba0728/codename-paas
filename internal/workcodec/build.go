package workcodec

import (
	"maps"
	"slices"
	"strings"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	BuilderRole       = agentv1.AgentRole_AGENT_ROLE_BUILDER
	RunBuildWork      = agentv1.Action_ACTION_RUN_BUILD
	BuildDeliveryWork = agentv1.Action_ACTION_DELIVER_SECRET
)

type BuildScope struct {
	Project, Environment work.ID
	Trust, Enrollment    work.Generation
}

type BuildAction struct {
	resource work.ResourceRef
	scope    BuildScope
	payload  *agentv1.RunBuild
}

func (BuildAction) Kind() work.ActionKind        { return work.ActionRunBuild }
func (a BuildAction) Resource() work.ResourceRef { return a.resource }
func (a BuildAction) Scope() BuildScope          { return a.scope }
func (a BuildAction) Input() *agentv1.RunBuild   { return Clone(a.payload) }

func IsRunBuild(envelope *SignedEnvelope) bool {
	return envelope.GetRole() == BuilderRole && envelope.GetAction() == RunBuildWork
}

// BindRunBuild projects the resource binding for admission and terminal receipts.
// Source and destination credential binding is the responsibility of the build effect.
func BindRunBuild(envelope *SignedEnvelope) (work.VerifiedEnvelope, error) {
	if !IsRunBuild(envelope) || envelope.TargetKind != ServerTarget ||
		envelope.Scope != agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT ||
		CheckEnvelopeDigests(envelope) != nil || envelope.GetInput().GetRunBuild().GetArtifactId() != envelope.ResourceId {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	return bindBuildAction(envelope, func(resource work.ResourceRef, scope BuildScope) (work.TypedAction, error) {
		return BuildAction{resource: resource, scope: scope, payload: Clone(envelope.Input.GetRunBuild())}, nil
	})
}

type BuildDelivery struct {
	resource        work.ResourceRef
	Scope           BuildScope
	Secret, Version work.ID
	Key, Purpose    string
	KeyID           work.Digest
	Sealed          []byte
}

func (BuildDelivery) Kind() work.ActionKind        { return work.ActionDeliverSecret }
func (a BuildDelivery) Resource() work.ResourceRef { return a.resource }

func BindBuildDelivery(envelope *SignedEnvelope) (work.VerifiedEnvelope, error) {
	if envelope.GetRole() != BuilderRole || envelope.GetAction() != BuildDeliveryWork ||
		envelope.GetTargetKind() != ServerTarget || envelope.GetScope() != agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT ||
		CheckEnvelopeDigests(envelope) != nil {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	return bindBuildAction(envelope, func(resource work.ResourceRef, scope BuildScope) (work.TypedAction, error) {
		d := envelope.Input.GetDeliverSecret()
		ref := d.GetSecret()
		if d.GetDestinationRef() != "build:"+resource.ID.String() || !IsBuilderFileMaterial(ref) || len(d.GetSealedValue()) == 0 || len(d.GetSealedValue()) > 128<<10 {
			return nil, ErrWorkDenied
		}
		secret, secretErr := work.ParseID(d.GetSecretId())
		version, versionErr := work.ParseID(ref.GetVersionId())
		keyID, keyOK := signerDigest(d.GetDeliveryKeyId())
		if secretErr != nil || versionErr != nil || !keyOK || secret == (work.ID{}) || version == (work.ID{}) || keyID == (work.Digest{}) {
			return nil, ErrWorkDenied
		}
		return BuildDelivery{resource: resource, Scope: scope, Secret: secret, Version: version, Key: ref.GetKey(), Purpose: ref.GetPurpose(),
			KeyID: keyID, Sealed: d.GetSealedValue()}, nil
	})
}

func IsBuilderFileMaterial(ref *agentv1.SecretVersionRef) bool {
	return ref.GetDelivery() == agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE &&
		validBuildMaterial(ref.GetPurpose(), ref.GetKey())
}

func validBuildMaterial(purpose, key string) bool {
	switch purpose {
	case "source-key":
		return key == "source-token"
	case "registry-push":
		return key == "registry-push"
	case "build":
		return key != "source-token" && key != "registry-push" && len(key) <= 64 && key != "" &&
			!strings.ContainsFunc(key, func(r rune) bool {
				return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-'
			})
	default:
		return false
	}
}

func bindBuildAction(envelope *SignedEnvelope, input func(work.ResourceRef, BuildScope) (work.TypedAction, error)) (work.VerifiedEnvelope, error) {
	key, agent, resource, err := edgeRouteIDs(envelope)
	project, projectErr := work.ParseID(envelope.ProjectId)
	environment, environmentErr := work.ParseID(envelope.EnvironmentId)
	if err != nil || projectErr != nil || environmentErr != nil || !work.ValidResource(resource) ||
		project == (work.ID{}) || environment == (work.ID{}) {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	action, err := input(resource, BuildScope{Project: project, Environment: environment,
		Trust: work.Generation(envelope.TrustGeneration), Enrollment: work.Generation(envelope.EnrollmentGeneration)})
	if err != nil {
		return work.VerifiedEnvelope{}, err
	}
	return work.BindVerifiedEnvelope(key, work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: agent},
		work.TypedAction(action), work.Digest(envelope.WorkDigest))
}

func BuildDeliveryBinding(key work.WorkKey, agent work.ID, generation work.Generation,
	keyID work.Digest, secret, version work.ID, purpose string) ([]byte, error) {
	return Canonical(&agentv1.SecretDeliveryBinding{
		InstallationId: key.InstallationID.String(), OrgId: key.OrganizationID.String(), AgentId: agent.String(), TargetId: key.TargetID.String(),
		EnrollmentGeneration: uint64(generation), DeliveryKeyId: keyID[:], SecretId: secret.String(), SecretVersionId: version.String(),
		Purpose: purpose, OperationId: key.OperationID.String(), Step: uint32(key.Step),
	})
}

func RecordVerifiedBuild(receipt *Receipt, evidence *work.VerifiedBuild) {
	if evidence != nil && receipt.ReceiptPhase == Completed && receipt.Code == "" {
		receipt.VerifiedGitBuild = &agentv1.VerifiedGitBuild{
			SourceId: evidence.Source.String(), RepositoryId: evidence.Repository, ApprovedRef: evidence.Ref,
			VerifiedCommit: evidence.Commit, ImageDigest: evidence.Image[:], VerifiedAt: Timestamp(evidence.VerifiedAt),
		}
	}
}

// RunBuildInput is the approved checkout and publication contract.
type RunBuildInput struct {
	Pool, Artifact, Source, PushVersion      work.ID
	RepositoryID, Ref, Commit, Context, File string
	Target, Repository                       string
	Arguments                                map[string]string
	Secrets                                  map[string]work.ID
}

func EncodeRunBuild(in RunBuildInput) ([]byte, error) {
	build := &agentv1.RunBuild{
		BuildPoolId: in.Pool.String(), ArtifactId: in.Artifact.String(), SourceConnectionId: in.Source.String(),
		RepositoryId: in.RepositoryID, SourceRef: in.Ref, SourceCommit: in.Commit, ContextRelativePath: in.Context,
		DockerfileRelativePath: in.File, StageTarget: in.Target, VerifyGitMembership: true,
		Destination: &agentv1.ImageReference{Repository: in.Repository, CredentialVersionId: in.PushVersion.String()},
	}
	for _, key := range slices.Sorted(maps.Keys(in.Arguments)) {
		build.BuildArgs = append(build.BuildArgs, &agentv1.EnvironmentEntry{Key: key, Value: in.Arguments[key]})
	}
	for _, key := range slices.Sorted(maps.Keys(in.Secrets)) {
		build.Secrets = append(build.Secrets, &agentv1.SecretVersionRef{Key: key, VersionId: in.Secrets[key].String(),
			Purpose: "build", Delivery: agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE})
	}
	return Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_RunBuild{RunBuild: build}})
}

type BuildDeliveryInput struct {
	Artifact, Secret, Version work.ID
	Key, Purpose              string
	KeyID                     work.Digest
	Sealed                    []byte
}

func EncodeBuildDelivery(in BuildDeliveryInput) ([]byte, error) {
	if !validBuildMaterial(in.Purpose, in.Key) || in.Artifact == (work.ID{}) {
		return nil, ErrWorkDenied
	}
	return encodeSealedDelivery("build:"+in.Artifact.String(), in.Key, in.Purpose, in.Secret, in.Version, in.KeyID, in.Sealed)
}

func encodeSealedDelivery(destination, key, purpose string, secret, version work.ID, keyID work.Digest, sealed []byte) ([]byte, error) {
	if secret == (work.ID{}) || version == (work.ID{}) || keyID == (work.Digest{}) || len(sealed) == 0 || len(sealed) > 128<<10 {
		return nil, ErrWorkDenied
	}
	return Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_DeliverSecret{DeliverSecret: &agentv1.DeliverSecret{
		DestinationRef: destination, SecretId: secret.String(), DeliveryKeyId: keyID[:],
		SealedValue: sealed, Secret: &agentv1.SecretVersionRef{Key: key, VersionId: version.String(),
			Purpose: purpose, Delivery: agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE},
	}}})
}
