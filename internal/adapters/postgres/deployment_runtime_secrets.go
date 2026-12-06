package postgres

import (
	"context"
	"encoding/json"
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

const runtimeSecretVersionsField = "runtimeSecretVersions"

const dockerReservationEnvironmentPredicate = `
NOT (r.immutable_spec->'services'->s.name::text ? 'env') OR
(jsonb_typeof(r.immutable_spec->'services'->s.name::text->'env') = 'object'
 AND r.immutable_spec->'services'->s.name::text->'env' <> '{}'::jsonb
 AND NOT EXISTS (
    SELECT FROM jsonb_each(CASE WHEN jsonb_typeof(r.immutable_spec->'services'->s.name::text->'env') = 'object'
                               THEN r.immutable_spec->'services'->s.name::text->'env' END) AS env(key,value)
    WHERE jsonb_typeof(env.value) <> 'object' OR NOT EXISTS (
        SELECT FROM revision_secrets binding
        JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(binding.org_id,binding.version_id,binding.purpose)
        JOIN secret_refs ref ON (ref.org_id,ref.id)=(v.org_id,v.secret_id)
        WHERE (binding.org_id,binding.revision_id,binding.service_id)=(r.org_id,r.id,s.id)
          AND v.purpose='runtime' AND v.revoked_at IS NULL AND ref.archived_at IS NULL AND NOT ref.needs_review
          AND (ref.project_id IS NULL OR ref.project_id=r.project_id)
          AND (ref.environment_id IS NULL OR ref.environment_id=r.environment_id)
          AND env.value=jsonb_build_object('secretRef',v.secret_id)
          AND (NOT (r.immutable_spec ? 'runtimeSecretVersions')
               OR v.id::text=r.immutable_spec->'runtimeSecretVersions'->s.id::text->>env.key)
    )
 ))`

// snapshotRuntimeSecretVersions preserves per-key pins even when two keys use
// different versions of the same secret. revision_secrets still owns the FK.
func (db *tenantTx) snapshotRuntimeSecretVersions(ctx context.Context, job ports.SupplyJob) (map[string]map[string]work.ID, error) {
	result := make(map[string]map[string]work.ID)
	if !slices.ContainsFunc(job.Source.Secrets, func(secret ports.SupplySecret) bool {
		return secret.Binding.Purpose == work.RuntimeSecretPurpose
	}) {
		return result, nil
	}
	rows, err := db.queries.ReadSupplyServices(ctx, sqlgen.ReadSupplyServicesParams{
		OrgID: db.org(), ProjectID: postgresID(job.Scope.ProjectID), EnvironmentID: postgresID(job.Scope.EnvironmentID),
		ApplicationID: postgresID(job.Application),
	})
	if err != nil {
		return nil, databaseError("could not snapshot runtime secret keys", err)
	}
	for _, row := range rows {
		keys, err := snapshotServiceRuntimePins(row, job.Source.Secrets)
		if err != nil {
			return nil, err
		}
		if len(keys) != 0 {
			result[work.ID(row.ID.Bytes).String()] = keys
		}
	}
	return result, nil
}

func snapshotServiceRuntimePins(row sqlgen.ReadSupplyServicesRow, approved []ports.SupplySecret) (map[string]work.ID, error) {
	var spec runtimeSecretServiceSpec
	var requested map[string]work.ID
	if json.Unmarshal(row.Spec, &spec) != nil || json.Unmarshal(row.SecretBindings, &requested) != nil {
		return nil, errcode.SECRET001
	}
	keys := make(map[string]work.ID)
	for key, raw := range spec.Env {
		if len(raw) != 0 && raw[0] == '"' {
			continue
		}
		secret, err := runtimeEnvSecret(raw)
		if err != nil {
			return nil, err
		}
		version := approvedRuntimeVersion(approved, row.ID.Bytes, secret, requested[key])
		if version == (work.ID{}) {
			return nil, errcode.SECRET001
		}
		keys[key] = version
	}
	return keys, nil
}

func approvedRuntimeVersion(approved []ports.SupplySecret, service, secret, version work.ID) work.ID {
	var latest ports.SupplySecret
	for _, pin := range approved {
		if pin.Service != service || pin.Binding.SecretID != secret || pin.Binding.Purpose != work.RuntimeSecretPurpose {
			continue
		}
		if version != (work.ID{}) && pin.Binding.VersionID == version {
			return version
		}
		if version == (work.ID{}) && pin.Generation > latest.Generation {
			latest = pin
		}
	}
	return latest.Binding.VersionID
}

func withRuntimeSecretVersions(spec, versions []byte) ([]byte, error) {
	if string(versions) == "{}" {
		return spec, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(spec, &fields) != nil || fields == nil {
		return nil, errcode.SECRET001
	}
	fields[runtimeSecretVersionsField] = versions
	return json.Marshal(fields)
}

type DockerSecretBinding struct {
	Ref    work.RuntimeSecret
	Secret work.ID
}

// DockerSecretBindings is a comparable representation of the sorted, value-free
// bindings. The worker compares its snapshot with the one read while leasing.
type DockerSecretBindings string

func (b DockerSecretBindings) Bindings() ([]DockerSecretBinding, error) {
	if b == "" {
		return nil, nil
	}
	var bindings []DockerSecretBinding
	if err := json.Unmarshal([]byte(b), &bindings); err != nil {
		return nil, errcode.SECRET001
	}
	return bindings, nil
}

func (b DockerSecretBindings) Refs() ([]work.RuntimeSecret, error) {
	bindings, err := b.Bindings()
	var refs []work.RuntimeSecret
	for _, binding := range bindings {
		refs = append(refs, binding.Ref)
	}
	return refs, err
}

type dockerSecretPin struct {
	secret, version work.ID
	fileOnly        bool
	allowed         bool
}

func readDockerSecretBindings(ctx context.Context, tx pgx.Tx, org, revision, service work.ID) (DockerSecretBindings, error) {
	var raw, pins, versionsRaw []byte
	err := tx.QueryRow(ctx, `
SELECT r.immutable_spec->'services'->(s.name::text), r.immutable_spec->'runtimeSecretVersions'->s.id::text,
       coalesce((SELECT jsonb_agg(jsonb_build_object(
            'Secret', v.secret_id, 'Version', v.id, 'FileOnly', ref.delivery_mode = 'file',
            'Allowed', v.revoked_at IS NULL AND ref.archived_at IS NULL AND NOT ref.needs_review
                AND (ref.project_id IS NULL OR ref.project_id = r.project_id)
                AND (ref.environment_id IS NULL OR ref.environment_id = r.environment_id)))
        FROM revision_secrets rs
        JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(rs.org_id,rs.version_id,rs.purpose)
        JOIN secret_refs ref ON (ref.org_id,ref.id)=(v.org_id,v.secret_id)
        WHERE (rs.org_id,rs.revision_id,rs.service_id)=(r.org_id,r.id,s.id) AND rs.purpose='runtime'), '[]'::jsonb)
FROM revisions r
JOIN services s ON (s.org_id,s.project_id,s.environment_id,s.application_id)
                  =(r.org_id,r.project_id,r.environment_id,r.application_id)
WHERE (r.org_id,r.id,s.id)=($1,$2,$3)`, postgresID(org), postgresID(revision), postgresID(service)).Scan(&raw, &versionsRaw, &pins)
	if err != nil {
		return "", databaseError("could not read revision runtime secret bindings", err)
	}
	var rows []struct {
		Secret, Version work.ID
		FileOnly        bool
		Allowed         bool
	}
	if json.Unmarshal(pins, &rows) != nil {
		return "", errcode.SECRET001
	}
	versions := make([]dockerSecretPin, 0, len(rows))
	for _, row := range rows {
		versions = append(versions, dockerSecretPin{row.Secret, row.Version, row.FileOnly, row.Allowed})
	}
	var byKey map[string]work.ID
	if len(versionsRaw) != 0 && json.Unmarshal(versionsRaw, &byKey) != nil {
		return "", errcode.SECRET001
	}
	return projectDockerSecretBindings(raw, versions, byKey)
}

type runtimeSecretServiceSpec struct {
	Env            map[string]json.RawMessage
	SecretDelivery map[string]string
}

func runtimeEnvSecret(raw []byte) (work.ID, error) {
	var ref struct{ SecretRef work.ID }
	if json.Unmarshal(raw, &ref) != nil || ref.SecretRef == (work.ID{}) {
		return work.ID{}, errcode.SECRET001
	}
	return ref.SecretRef, nil
}

func projectDockerSecretBindings(raw []byte, pins []dockerSecretPin, byKey map[string]work.ID) (DockerSecretBindings, error) {
	var spec runtimeSecretServiceSpec
	if len(raw) != 0 && json.Unmarshal(raw, &spec) != nil {
		return "", errcode.SECRET001
	}
	var bindings []DockerSecretBinding
	used := make(map[work.ID]bool, len(pins))
	for key, value := range spec.Env {
		if len(value) > 0 && value[0] == '"' {
			continue
		}
		secret, err := runtimeEnvSecret(value)
		if err != nil {
			return "", err
		}
		version := byKey[key]
		pin, ok := selectDockerSecretPin(pins, secret, version)
		mode, valid := ports.ResolveSecretDelivery(key, spec.SecretDelivery[key], pin.fileOnly)
		_, hasFileEnv := spec.Env[key+"_FILE"]
		if !ok || !valid || hasFileEnv || byKey != nil && version == (work.ID{}) {
			return "", errcode.SECRET001
		}
		bindings = append(bindings, DockerSecretBinding{
			Ref: work.RuntimeSecret{Key: key, Version: pin.version, Compat: mode == "compat"}, Secret: pin.secret,
		})
		used[pin.version] = true
	}
	if len(used) != len(pins) || byKey != nil && len(byKey) != len(bindings) {
		return "", errcode.SECRET001
	}
	if len(bindings) == 0 {
		return "", nil
	}
	refs := make([]work.RuntimeSecret, len(bindings))
	for i, binding := range bindings {
		refs[i] = binding.Ref
	}
	if !work.ValidRuntimeSecrets(refs) {
		return "", errcode.SECRET001
	}
	slices.SortFunc(bindings, func(a, b DockerSecretBinding) int { return strings.Compare(a.Ref.Key, b.Ref.Key) })
	encoded, err := json.Marshal(bindings)
	return DockerSecretBindings(encoded), err
}

func selectDockerSecretPin(pins []dockerSecretPin, secret, version work.ID) (dockerSecretPin, bool) {
	var selected dockerSecretPin
	for _, pin := range pins {
		if pin.secret != secret || version != (work.ID{}) && version != pin.version {
			continue
		}
		if !pin.allowed || selected.version != (work.ID{}) {
			return dockerSecretPin{}, false
		}
		selected = pin
	}
	return selected, selected.version != (work.ID{})
}

func (store *Store) WithDockerSecretMaterial(ctx context.Context, key ports.StepKey, source DockerStep, binding DockerSecretBinding,
	use func(model.ScopeRef, ports.SecretVersionRef, ports.StorageCiphertext, [32]byte) error) error {
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		ref := ports.SecretVersionRef{SecretID: binding.Secret, VersionID: binding.Ref.Version, Purpose: work.RuntimeSecretPurpose}
		var payload ports.StorageCiphertext
		var project, environment pgtype.UUID
		var public []byte
		err := tx.QueryRow(ctx, `
SELECT payload.key_id,payload.ciphertext,seal.public_key,ref.project_id,ref.environment_id
FROM revision_secrets rs
JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(rs.org_id,rs.version_id,rs.purpose)
JOIN secret_payloads payload ON (payload.org_id,payload.version_id,payload.purpose)=(v.org_id,v.id,v.purpose)
JOIN secret_refs ref ON (ref.org_id,ref.id)=(v.org_id,v.secret_id)
JOIN agents a ON (a.org_id,a.id,a.target_id)=(rs.org_id,$6,$7)
JOIN agent_sealing_keys seal ON (seal.org_id,seal.agent_id,seal.enrollment_generation)=(a.org_id,a.id,a.enrollment_generation)
WHERE (rs.org_id,rs.revision_id,rs.service_id,v.id,v.secret_id)=($1,$2,$3,$4,$5) AND rs.purpose='runtime'
  AND v.revoked_at IS NULL AND ref.archived_at IS NULL AND NOT ref.needs_review
  AND (ref.project_id IS NULL OR ref.project_id=rs.project_id)
  AND (ref.environment_id IS NULL OR ref.environment_id=rs.environment_id)
  AND a.revoked_at IS NULL AND (a.enrollment_generation,a.trust_generation)=($8,$9)
  AND seal.key_id=$10 AND seal.retired_at IS NULL AND seal.revoked_at IS NULL`,
			postgresID(key.OrganizationID), postgresID(source.Revision), postgresID(source.Service), postgresID(ref.VersionID),
			postgresID(ref.SecretID), postgresID(source.Agent), postgresID(source.Target), signedStepGeneration(source.Enrollment),
			signedStepGeneration(uint64(key.TrustGeneration)), source.PullKey[:]).
			Scan(&payload.KeyID, &payload.Data, &public, &project, &environment)
		defer clear(payload.Data)
		if err != nil || len(public) != 32 {
			return errcode.SECRET001
		}
		scope := model.ScopeRef{InstallationID: store.installation, OrganizationID: key.OrganizationID,
			ProjectID: project.Bytes, EnvironmentID: environment.Bytes}
		return use(scope, ref, payload, [32]byte(public))
	})
}
