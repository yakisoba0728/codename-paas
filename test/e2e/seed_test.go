//go:build linux && integration

package e2e

import (
	"fmt"
	"slices"

	"github.com/codename-dev/codename/internal/platform/id"
)

type seedStatement struct {
	query string
	args  []any
}

type appLayout struct {
	name, project, environment string
	rollback                   bool
}

// seed creates the read model that unexposed REST operations and the worker would otherwise produce, and a second
// organization of the installation that the owner is not a member of.
// chaos adds that many open-environment applications the fault harness can plan and apply against independently.
func (p *controlPlane) seed(subject string, chaos int) (any, error) {
	err := p.admin.QueryRow(p.ctx, "SELECT org_id::text FROM codename.installation_owners WHERE installation_id=$1",
		p.installation.String()).Scan(&p.org)
	if err != nil {
		return nil, err
	}
	var session string
	err = p.admin.QueryRow(p.ctx, `SELECT id::text FROM codename.human_sessions WHERE user_id=$1 AND revoked_at IS NULL
ORDER BY authenticated_at DESC LIMIT 1`, subject).Scan(&session)
	if err != nil {
		return nil, err
	}
	ids, err := freshIDs("project", "protected", "open", "outsideProject", "outsideEnvironment", "other")
	if err != nil {
		return nil, err
	}
	ids["org"] = p.org
	statements := []seedStatement{
		{"INSERT INTO codename.organizations (id,installation_id,name) VALUES ($1,$2,'other')",
			[]any{ids["other"], p.installation.String()}},
		{"INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'parity'),($1,$3,'outside')",
			[]any{p.org, ids["project"], ids["outsideProject"]}},
		{`INSERT INTO codename.environments (org_id,project_id,id,name,protected)
VALUES ($1,$2,$3,'protected',true),($1,$2,$4,'open',false),($1,$5,$6,'outside',true)`,
			[]any{p.org, ids["project"], ids["protected"], ids["open"], ids["outsideProject"], ids["outsideEnvironment"]}},
	}
	apps := map[string]seededApp{}
	layouts := []appLayout{
		{"deploy-rest", ids["project"], ids["protected"], false}, {"deploy-cli", ids["project"], ids["protected"], false},
		{"deploy-mcp", ids["project"], ids["protected"], false}, {"deploy-write", ids["project"], ids["protected"], false},
		{"rollback-rest", ids["project"], ids["open"], true},
		{"rollback-cli", ids["project"], ids["open"], true}, {"rollback-mcp", ids["project"], ids["open"], true},
		{"rollback-spare", ids["project"], ids["open"], true}, {"outside", ids["outsideProject"], ids["outsideEnvironment"], false},
	}
	for index := range chaos {
		layouts = append(layouts, appLayout{fmt.Sprintf("chaos-%d", index), ids["project"], ids["open"], true})
	}
	for _, entry := range layouts {
		app, rows, err := p.appStatements(p.org, entry, subject, session)
		if err != nil {
			return nil, err
		}
		apps[entry.name] = app
		statements = append(statements, rows...)
		// This journey seeds revisions as previous deployments, then reviews new operations on each app.
		statements = append(statements, seedStatement{`UPDATE codename.operations SET phase='Succeeded',finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2)`, []any{p.org, app.Operation}})
	}
	tx, err := p.admin.Begin(p.ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(p.ctx) }()
	for index, statement := range statements {
		if _, err := tx.Exec(p.ctx, statement.query, statement.args...); err != nil {
			return nil, fmt.Errorf("seed statement %d: %w", index, err)
		}
	}
	return map[string]any{"ids": ids, "apps": apps}, tx.Commit(p.ctx)
}

func freshIDs(names ...string) (map[string]string, error) {
	ids := make(map[string]string, len(names))
	for _, name := range names {
		value, err := (id.Random{}).New()
		if err != nil {
			return nil, err
		}
		ids[name] = value.String()
	}
	return ids, nil
}

// appStatements mirrors seedReleaseProcess with names and digests unique per application in org.
func (p *controlPlane) appStatements(org string, entry appLayout, actor, session string) (seededApp, []seedStatement, error) {
	ids, err := freshIDs("app", "plan", "operation", "registry", "artifact", "revision", "service", "server", "target",
		"agent", "group", "placement")
	if err != nil {
		return seededApp{}, nil, err
	}
	scoped := []any{org, entry.project, entry.environment, ids["app"]}
	with := func(values ...any) []any { return slices.Concat(scoped, values) }
	origin, revision := entry.name+"-origin", entry.name+"-revision"
	statements := []seedStatement{
		{`INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec)
VALUES ($1,$2,$3,$4,$5,decode(repeat('55',32),'hex'),'{}')`, with(entry.name)},
		{`INSERT INTO codename.change_plans (org_id,project_id,environment_id,id,actor_id,actor_kind,action,subject_kind,subject_id,
input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,
impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,$5,$6,'human','planAppDeploy','Application',$4,sha256(convert_to($7,'UTF8')),sha256(convert_to($7,'UTF8')),
sha256(convert_to($7,'UTF8')),'{}','[]',1,1,1,'change','rolling',1,'Applied',now()+interval '1 hour')`,
			with(ids["plan"], actor, origin)},
		{`INSERT INTO codename.operations (org_id,project_id,environment_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase)
VALUES ($1,$2,$3,$5,$6,sha256(convert_to($8,'UTF8')),$7,'Application',$4,'planAppDeploy','environment','managed',$7,1,1,'Queued')`,
			with(ids["operation"], ids["plan"], actor, origin)},
		{`INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,
authority,principal_user_id,principal_session_id) VALUES ($1,$2,1,$3,$4,sha256(convert_to($6,'UTF8')),'managed',$4,$5)`,
			[]any{org, ids["operation"], ids["app"], actor, session, origin}},
		{"INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository) VALUES ($1,$2,$3,'https://registry.example.test',$4)",
			[]any{org, ids["registry"], entry.name, entry.name}},
		{`INSERT INTO codename.artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ($1,$2,$3,$4,$5,$6,sha256(convert_to($7,'UTF8')),ARRAY['linux/amd64'])`, with(ids["artifact"], ids["registry"], revision)},
		{`INSERT INTO codename.revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,
origin_operation_id,origin_plan_id) VALUES ($1,$2,$3,$4,$5,sha256(convert_to($8,'UTF8')),'{}',$6,$7)`,
			with(ids["revision"], ids["operation"], ids["plan"], revision)},
		{`INSERT INTO codename.revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
VALUES ($1,$2,$3,$4,$5,$6)`, with(ids["revision"], ids["artifact"])},
		{`INSERT INTO codename.services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ($1,$2,$3,$4,$5,'web','replicated','{}')`, with(ids["service"])},
		{"INSERT INTO codename.servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,$3,'{workload}','byo')",
			[]any{org, ids["server"], entry.name}},
		{"INSERT INTO codename.targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)", []any{org, ids["target"], ids["server"]}},
		{`INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,'{workload}',sha256(convert_to($4,'UTF8')),sha256(convert_to($5,'UTF8')),1,1,now())`,
			[]any{org, ids["agent"], ids["target"], entry.name + "-fingerprint", entry.name + "-delivery"}},
		{"INSERT INTO codename.placement_groups (org_id,id,name,runtime) VALUES ($1,$2,$3,'docker')", []any{org, ids["group"], entry.name}},
		{"INSERT INTO codename.placement_group_grants (org_id,project_id,environment_id,group_id) VALUES ($1,$2,$3,$4)",
			[]any{org, entry.project, entry.environment, ids["group"]}},
		{"INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'docker')",
			[]any{org, ids["group"], ids["target"]}},
		{`INSERT INTO codename.placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
VALUES ($1,$2,$3,$4,$5,$6,$7,'default',1)`, with(ids["placement"], ids["service"], ids["group"])},
	}
	if entry.rollback {
		statements = append(statements, seedStatement{`INSERT INTO codename.release_placement_states
(org_id,project_id,environment_id,application_id,placement_id,last_healthy_revision_id) VALUES ($1,$2,$3,$4,$5,$6)`,
			with(ids["placement"], ids["revision"])})
	}
	return seededApp{ID: ids["app"], Project: entry.project, Environment: entry.environment,
		Revision: ids["revision"], Placement: ids["placement"], Service: ids["service"], Server: ids["server"], Target: ids["target"],
		Agent: ids["agent"], Group: ids["group"], Plan: ids["plan"], Operation: ids["operation"], Registry: ids["registry"]}, statements, nil
}
