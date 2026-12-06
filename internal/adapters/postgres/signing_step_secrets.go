package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
)

const dockerRuntimeDeliveryAuthority = `
stage.phase = 0 AND stage.lifecycle AND intent.resource_id = service.id AND intent.delivery_purpose = 'runtime'
AND EXISTS (
    SELECT FROM revision_secrets binding JOIN secret_versions version
        ON (version.org_id,version.id,version.purpose)=(binding.org_id,binding.version_id,binding.purpose)
    WHERE (binding.org_id,binding.revision_id,binding.service_id)=(revision.org_id,revision.id,service.id)
      AND (version.secret_id,version.id,version.purpose)=(intent.delivery_secret_id,intent.delivery_secret_version_id,intent.delivery_purpose)
      AND version.revoked_at IS NULL
)`

func dockerSigningStage(step work.StepNumber) (work.StepNumber, bool) {
	if ensure, _, delivery := work.ParseDockerSecretStep(step); delivery {
		return ensure, true
	}
	return step, false
}

func dockerSigningGroup(step work.StepNumber) (work.StepNumber, bool) {
	stage, runtimeDelivery := dockerSigningStage(step)
	logical, _, pull := work.DockerPullStep(stage)
	return logical, runtimeDelivery || pull
}

func (tx *SigningStepTx) MatchesRuntimeSecretIntent(ctx context.Context, e ManagedStepEvidence, binding DockerSecretBinding, key work.Digest) (bool, error) {
	var matched bool
	err := tx.tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM step_signing_intents
    WHERE (org_id,operation_id,step_no,attempt)=($1,$2,$3,$4)
      AND (delivery_secret_id,delivery_secret_version_id,delivery_key_id,delivery_purpose)=($5,$6,$7,'runtime')
)`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)), signedStepNumber(uint32(tx.key.Step)),
		signedStepNumber(e.Lease.Attempt), postgresID(binding.Secret), postgresID(binding.Ref.Version), key[:]).Scan(&matched)
	return matched, databaseError("could not read runtime secret signing intent", err)
}
