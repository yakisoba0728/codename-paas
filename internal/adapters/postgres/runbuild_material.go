package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type BuildMaterial struct {
	Ref ports.SecretVersionRef
	Key string
}

type BuildNode struct {
	Target, Agent      work.ID
	KeyID              work.Digest
	PublicKey          [32]byte
	Policy, Enrollment work.Generation
}

const buildMembers = `
SELECT s.id, s.generation::bigint, target.id, agent.id, agent.enrollment_generation::bigint,
       key.key_id::bytea, key.public_key, op.policy_generation::bigint
FROM operations op
JOIN build_pools pool ON pool.org_id=op.org_id AND pool.id=$3 AND pool.generation=$4
JOIN build_pool_members m ON (m.org_id,m.pool_id)=(pool.org_id,pool.id)
JOIN servers s ON (s.org_id,s.id)=(m.org_id,m.server_id)
JOIN targets target ON (target.org_id,target.server_id)=(s.org_id,s.id) AND target.runtime='docker'
JOIN agents agent ON (agent.org_id,agent.target_id)=(target.org_id,target.id)
JOIN agent_sealing_keys key ON (key.org_id,key.agent_id,key.enrollment_generation)=(agent.org_id,agent.id,agent.enrollment_generation)
WHERE op.org_id=$1 AND op.id=$2 AND op.trust_generation=$5
  AND s.roles=ARRAY['builder']::agent_role[] AND s.decommissioned_at IS NULL
  AND agent.approved_roles=ARRAY['builder']::agent_role[] AND agent.trust_generation=op.trust_generation
  AND agent.approved_at IS NOT NULL AND agent.revoked_at IS NULL AND key.retired_at IS NULL AND key.revoked_at IS NULL
  AND ($6::uuid IS NULL OR agent.id=$6)
ORDER BY s.id, agent.id LIMIT 101`

func loadBuildNode(ctx context.Context, tx pgx.Tx, job ports.SupplyJob, selected work.ID) (BuildNode, error) {
	git := job.Source.Git
	rows, err := tx.Query(ctx, buildMembers, postgresID(job.Ref.Organization), rowID(job), postgresID(git.Pool),
		signedStepGeneration(uint64(git.PoolGeneration)), signedStepGeneration(uint64(job.Ref.TrustGeneration)), postgresID(selected))
	if err != nil {
		return BuildNode{}, databaseError("could not load builder membership", err)
	}
	defer rows.Close()
	for rows.Next() {
		var server, target, agent pgtype.UUID
		var generation, enrollment, policy int64
		var key, public []byte
		if err := rows.Scan(&server, &generation, &target, &agent, &enrollment, &key, &public, &policy); err != nil {
			return BuildNode{}, databaseError("could not read builder membership", err)
		}
		approved := ports.BuildMember{Server: server.Bytes, Generation: work.Generation(unsignedCounter(generation))}
		if !slices.Contains(git.Builders, approved) {
			continue
		}
		if len(key) != 32 || len(public) != 32 || enrollment <= 0 || policy <= 0 {
			return BuildNode{}, ErrTenantScope
		}
		return BuildNode{Target: target.Bytes, Agent: agent.Bytes, KeyID: work.Digest(key), PublicKey: [32]byte(public),
			Policy: work.Generation(unsignedCounter(policy)), Enrollment: work.Generation(unsignedCounter(enrollment))}, nil
	}
	if err := rows.Err(); err != nil {
		return BuildNode{}, databaseError("could not finish builder membership", err)
	}
	return BuildNode{}, ErrNotFound
}

func (store *Store) Builder(ctx context.Context, job ports.SupplyJob, selected work.ID) (BuildNode, []BuildMaterial, error) {
	var node BuildNode
	var material []BuildMaterial
	err := store.inWorkerTx(ctx, job.Ref.Organization, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		node, err = loadBuildNode(ctx, tx, job, selected)
		if err != nil {
			return err
		}
		material, err = loadBuildMaterial(ctx, tx, job)
		return err
	})
	return node, material, err
}

func loadBuildMaterial(ctx context.Context, tx pgx.Tx, job ports.SupplyJob) ([]BuildMaterial, error) {
	source, err := buildVersion(ctx, tx, job.Scope, job.Source.Git.AppKey, "source-key")
	if err != nil {
		return nil, err
	}
	registry, err := buildVersion(ctx, tx, job.Scope, job.Source.PushCredential, "registry-push")
	if err != nil {
		return nil, err
	}
	material := []BuildMaterial{{Ref: source, Key: "source-token"}, {Ref: registry, Key: "registry-push"}}
	secrets := make(map[work.ID]BuildMaterial)
	for _, secret := range job.Source.Secrets {
		if secret.Binding.Purpose != "build" {
			continue
		}
		item := BuildMaterial{Ref: secret.Binding, Key: secret.Name}
		prior, duplicate := secrets[item.Ref.SecretID]
		if duplicate && prior != item {
			return nil, ErrTenantScope
		}
		secrets[item.Ref.SecretID] = item
	}
	seen := map[string]bool{"source-token": true, "registry-push": true}
	for _, id := range job.Source.Git.Build.Secrets {
		item, ok := secrets[id]
		if !ok || seen[item.Key] {
			return nil, ErrTenantScope
		}
		approved, err := buildVersion(ctx, tx, job.Scope, item.Ref.VersionID, item.Ref.Purpose)
		if err != nil || approved != item.Ref {
			return nil, ErrTenantScope
		}
		seen[item.Key] = true
		material = append(material, item)
	}
	if len(material) != len(secrets)+2 {
		return nil, ErrTenantScope
	}
	slices.SortFunc(material[2:], func(a, b BuildMaterial) int { return strings.Compare(a.Key, b.Key) })
	return material, nil
}

const usableBuildVersion = `
FROM secret_versions v JOIN secret_refs ref ON (ref.org_id,ref.id)=(v.org_id,v.secret_id)
WHERE v.org_id=$1 AND v.id=$2 AND v.purpose=$3 AND v.revoked_at IS NULL
  AND ref.archived_at IS NULL AND NOT ref.needs_review
  AND (ref.project_id IS NULL OR ref.project_id=$4)
  AND (ref.environment_id IS NULL OR ref.environment_id=$5)`

func buildVersion(ctx context.Context, tx pgx.Tx, scope model.ScopeRef, version work.ID, purpose ports.SecretPurpose) (ports.SecretVersionRef, error) {
	var secret pgtype.UUID
	err := tx.QueryRow(ctx, "SELECT v.secret_id "+usableBuildVersion, postgresID(scope.OrganizationID), postgresID(version), string(purpose),
		postgresID(scope.ProjectID), postgresID(scope.EnvironmentID)).Scan(&secret)
	return ports.SecretVersionRef{SecretID: secret.Bytes, VersionID: version, Purpose: purpose}, rowError("could not read approved build material", err)
}

func (store *Store) BuildCiphertext(ctx context.Context, job ports.SupplyJob, ref ports.SecretVersionRef) (ports.StorageCiphertext, model.ScopeRef, error) {
	if ref.Purpose != "build" && ref.Purpose != "registry-push" {
		return ports.StorageCiphertext{}, model.ScopeRef{}, errcode.SECRET001
	}
	var encrypted ports.StorageCiphertext
	scope := job.Scope
	err := store.inWorkerTx(ctx, job.Ref.Organization, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		const query = `
SELECT payload.key_id,payload.ciphertext,ref.project_id,ref.environment_id
FROM secret_payloads payload
JOIN LATERAL (SELECT ref.project_id,ref.environment_id ` + usableBuildVersion + ` AND v.secret_id=$6) ref ON true
WHERE (payload.org_id,payload.version_id,payload.purpose)=($1,$2,$3)`
		var project, environment pgtype.UUID
		err := tx.QueryRow(ctx, query, postgresID(job.Ref.Organization), postgresID(ref.VersionID), string(ref.Purpose),
			postgresID(job.Scope.ProjectID), postgresID(job.Scope.EnvironmentID), postgresID(ref.SecretID)).
			Scan(&encrypted.KeyID, &encrypted.Data, &project, &environment)
		scope.ProjectID, scope.EnvironmentID = project.Bytes, environment.Bytes
		return rowError("could not load approved build ciphertext", err)
	})
	if errors.Is(err, ErrNotFound) {
		err = errcode.SECRET001
	}
	return encrypted, scope, err
}
