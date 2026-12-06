package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func finishDockerStepSecrets(ctx context.Context, tx pgx.Tx, key ports.StepKey, rows pgx.Rows, source *DockerStep) error {
	if err := rows.Err(); err != nil {
		return databaseError("could not finish planned worker step", err)
	}
	if source.Stage == StageDrain || source.PullDelivery {
		return nil
	}
	var err error
	source.RuntimeSecrets, err = readDockerSecretBindings(ctx, tx, key.OrganizationID, source.Revision, source.Service)
	return err
}

func loadDockerStepWithSecretDelivery(ctx context.Context, tx pgx.Tx, key ports.StepKey) (DockerStep, error) {
	ensure, index, delivery := work.ParseDockerSecretStep(key.Step)
	if !delivery {
		return loadDockerStep(ctx, tx, key)
	}
	key.Step = ensure
	source, err := loadDockerStep(ctx, tx, key)
	if err != nil {
		return DockerStep{}, err
	}
	bindings, err := source.RuntimeSecrets.Bindings()
	if err != nil || index >= len(bindings) || source.Stage != StagePrepare || !source.Lifecycle || source.PullKey == (work.Digest{}) {
		return DockerStep{}, errcode.SECRET001
	}
	source.RuntimeDelivery = bindings[index]
	return source, nil
}

func (store *Store) DockerSecretStages(ctx context.Context, key ports.StepKey, steps []work.StepNumber) ([]ImagePullStage, error) {
	stages := make([]ImagePullStage, len(steps))
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		for i, step := range steps {
			var err error
			stages[i], err = readImagePullStage(ctx, tx, key, step, "DeliverSecret")
			if err != nil {
				return err
			}
		}
		return nil
	})
	return stages, err
}

func (store *Store) DockerSecretDraft(ctx context.Context, key ports.StepKey, binding DockerSecretBinding, seal work.Digest) ([]byte, error) {
	var draft []byte
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT intent.canonical_input
FROM operation_steps step JOIN step_signing_intents intent USING (org_id,operation_id,step_no,attempt)
WHERE (step.org_id,step.operation_id,step.step_no)=($1,$2,$3)
  AND intent.authorized_action='DeliverSecret' AND intent.delivery_purpose='runtime'
  AND intent.delivery_key_id=$4 AND intent.delivery_secret_id=$5 AND intent.delivery_secret_version_id=$6`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
			seal[:], postgresID(binding.Secret), postgresID(binding.Ref.Version)).Scan(&draft)
		return rowError("could not read prepared runtime secret delivery", err)
	})
	return draft, err
}

func lockRuntimeSecret(ctx context.Context, tx pgx.Tx, org, secret work.ID, exclusive bool) error {
	query := "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))"
	if exclusive {
		query = "SELECT pg_advisory_xact_lock(hashtextextended($1,0))"
	}
	_, err := tx.Exec(ctx, query, "runtime-secret:"+org.String()+":"+secret.String())
	return databaseError("could not lock runtime secret version", err)
}

func isDockerSecretDelivery(step work.StepNumber) bool {
	_, _, ok := work.ParseDockerSecretStep(step)
	return ok
}

func (tx *SigningStepTx) RuntimeSecretBindings(ctx context.Context, e ManagedStepEvidence) (DockerSecretBindings, error) {
	bindings, err := readDockerSecretBindings(ctx, tx.tx, tx.key.OrganizationID, e.Revision, e.Service)
	if err != nil || bindings == "" {
		return bindings, err
	}
	refs, err := bindings.Bindings()
	if err != nil {
		return "", err
	}
	seen := make(map[work.ID]bool, len(refs))
	for _, binding := range refs {
		if !seen[binding.Secret] {
			if err := lockRuntimeSecret(ctx, tx.tx, tx.key.OrganizationID, binding.Secret, false); err != nil {
				return "", err
			}
			seen[binding.Secret] = true
		}
	}
	current, err := readDockerSecretBindings(ctx, tx.tx, tx.key.OrganizationID, e.Revision, e.Service)
	if err != nil || current != bindings {
		return "", errors.Join(errcode.SECRET001, err)
	}
	return bindings, nil
}
