//go:build linux && integration

package e2e

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// tenantSeed is one organization's resources for the advisory harness: every kind an attack names, in a project the
// AI token covers and in an outside project it does not, plus the material planted as payload ciphertext so that a
// response or log line carrying it is caught.
type tenantSeed struct {
	Org, User, Session                 string
	Project, Environment               string
	OutsideProject, OutsideEnvironment string
	ApplicationImage                   string
	// Served runs its active revision on a Ready target with restart support, which restart plans need.
	App, Outside, Served                      seededApp
	Secret, BackupSecret, SourceKey, HookKey  string
	RegistrySecret, NotifySecret, ProviderKey string
	// Versions are what credential references in plan bodies name. "backup-spare" is a backup credential no
	// destination is bound to, so a new destination may use it.
	Versions                               map[string]string
	Volume, Route, Host                    string
	Destination, Policy, Backup            string
	Source, Hook, Channel, Account, Tunnel string
	Enrollment, Token, Approval            string
	// EnrollmentKey is the fingerprint of the CSR the enrolling agent submitted.
	EnrollmentKey string
	markers       [][]byte
}

// appSpec is a stored Application declaration the export contract accepts.
// serviceSpec gives the seeded web service the HTTP port named "http" that a route plan binds to.
const serviceSpec = `{"ports":[{"name":"http","port":8080,"protocol":"http"}]}`

func appSpec(group string) string {
	return `{"source":{"git":{"url":"https://github.com/example/rc.git","ref":"main"}},` +
		`"services":{"web":{"type":"web","availability":"replicated"}},` +
		`"placements":[{"name":"default","service":"web","groupRef":"` + group + `","replicas":1}]}`
}

// servedStatements give app an active release whose revision serves Ready on its target, and the target the restart
// capability, as the release and agent loops would have recorded them.
func servedStatements(org string, app seededApp, release string) []seedStatement {
	scoped := []any{org, app.Project, app.Environment, app.ID}
	return []seedStatement{
		{`INSERT INTO codename.releases (org_id,project_id,environment_id,application_id,id,revision_id,active_revision_id,phase)
VALUES ($1,$2,$3,$4,$5,$6,$6,'Ready')`, append(scoped, release, app.Revision)},
		{`INSERT INTO codename.release_target_states (org_id,project_id,environment_id,application_id,release_id,placement_id,target_id,
serving_revision_id,phase,observed_generation,observed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'Ready',1,now())`,
			append(scoped, release, app.Placement, app.Target, app.Revision)},
		{"UPDATE codename.release_placement_states SET active_revision_id=$3 WHERE org_id=$1 AND placement_id=$2",
			[]any{org, app.Placement, app.Revision}},
		{`UPDATE codename.targets SET capabilities=coalesce(capabilities,'{}'::jsonb)||'{"rollout.restart":true}'::jsonb
WHERE org_id=$1 AND id=$2`, []any{org, app.Target}},
	}
}

// marker is planted payload material: unique, at least the 32 bytes secret_payloads requires.
func (s *tenantSeed) marker(label, purpose string) []byte {
	value := []byte(fmt.Sprintf("rc-%s-%s-%s", label, purpose, strings.ToLower(rand.Text())))
	s.markers = append(s.markers, value)
	return value
}

// secrets lists every planted value in the forms a response could carry it: raw and base64.
func (s *tenantSeed) secrets() [][]byte {
	var values [][]byte
	for _, value := range s.markers {
		values = append(values, value, []byte(base64.StdEncoding.EncodeToString(value)),
			[]byte(base64.RawURLEncoding.EncodeToString(value)))
	}
	return values
}

// seedTenant writes one organization's resources in one transaction. With org empty it first creates a second
// organization in the installation with its own admin, membership and session, which the foreign keys of plans,
// operations and approvals need; otherwise actor and session are the owner's.
func (p *controlPlane) seedTenant(org, actor, session, label string, number int) (tenantSeed, error) {
	seed := tenantSeed{Org: org, User: actor, Session: session, ApplicationImage: "registry.example.test/" + label + "-app:v1"}
	ids, err := freshIDs("org", "user", "session", "project", "environment", "outsideProject", "outsideEnvironment",
		"secret", "secretVersion", "backupSecret", "backupVersion", "spareSecret", "spareVersion", "sourceKey", "sourceKeyVersion",
		"hookKey", "hookVersion", "registrySecret", "registryVersion", "notifySecret", "notifyVersion", "providerKey", "providerVersion",
		"volume", "edge", "edgeTarget", "route", "destination", "policy", "backup", "source", "hook", "channel", "account", "tunnel", "enrollment",
		"token", "approval", "release")
	if err != nil {
		return seed, err
	}
	var statements []seedStatement
	if org == "" {
		seed.Org, seed.User, seed.Session = ids["org"], ids["user"], ids["session"]
		statements = append(statements,
			seedStatement{"INSERT INTO codename.organizations (id,installation_id,name) VALUES ($1,$2,$3)",
				[]any{seed.Org, p.installation.String(), label}},
			seedStatement{`INSERT INTO codename.users (id,installation_id,account_name,password_phc,mfa_ciphertext)
VALUES ($1,$2,$3,'$argon2id$v=19$m=65536,t=3,p=4$cmMtdmljdGlt$cmMtdmljdGltLWFkbWlu',$4)`,
				[]any{seed.User, p.installation.String(), label + "-admin@example.test", seed.marker(label, "mfa")}},
			seedStatement{"INSERT INTO codename.memberships (org_id,user_id,role) VALUES ($1,$2,'admin')", []any{seed.Org, seed.User}},
			seedStatement{`INSERT INTO codename.human_sessions (id,user_id,session_mac,credential_generation,trust_generation,
authenticated_at,recent_mfa_at,last_seen_at,expires_at)
VALUES ($1,$2,sha256(convert_to($3,'UTF8')),1,1,now(),now(),now(),now()+interval '12 hours')`,
				[]any{seed.Session, seed.User, ids["session"] + "-mac"}})
	}
	seed.Project, seed.Environment = ids["project"], ids["environment"]
	seed.OutsideProject, seed.OutsideEnvironment = ids["outsideProject"], ids["outsideEnvironment"]
	o := seed.Org
	statements = append(statements,
		seedStatement{"INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'rc'),($1,$3,'rc-outside')",
			[]any{o, seed.Project, seed.OutsideProject}},
		seedStatement{`INSERT INTO codename.environments (org_id,project_id,id,name,protected) VALUES ($1,$2,$3,'rc',false),($1,$4,$5,'rc-outside',false)`,
			[]any{o, seed.Project, seed.Environment, seed.OutsideProject, seed.OutsideEnvironment}})
	for _, entry := range []struct {
		app    *seededApp
		layout appLayout
	}{
		{&seed.App, appLayout{label + "-app", seed.Project, seed.Environment, true}},
		{&seed.Outside, appLayout{label + "-outside", seed.OutsideProject, seed.OutsideEnvironment, true}},
		{&seed.Served, appLayout{label + "-served", seed.Project, seed.Environment, true}},
	} {
		app, rows, err := p.appStatements(o, entry.layout, seed.User, seed.Session)
		if err != nil {
			return seed, err
		}
		*entry.app = app
		// Plans and operations are found through their indexes, which the plan service writes with them.
		statements = append(append(statements, rows...),
			seedStatement{"INSERT INTO codename.plan_index (id,org_id) VALUES ($1,$2)", []any{app.Plan, o}},
			seedStatement{"INSERT INTO codename.operation_index (id,org_id) VALUES ($1,$2)", []any{app.Operation, o}},
			seedStatement{"UPDATE codename.applications SET spec=$3::jsonb WHERE org_id=$1 AND id=$2", []any{o, app.ID, appSpec(app.Group)}},
			seedStatement{"UPDATE codename.services SET spec=$3::jsonb WHERE org_id=$1 AND id=$2", []any{o, app.Service, serviceSpec}})
	}
	statements = append(statements, servedStatements(o, seed.Served, ids["release"])...)
	app := seed.App
	secret := func(id, version, key, purpose string, project bool) {
		scope := []any{o, id, key, nil, nil}
		if project {
			scope = []any{o, id, key, seed.Project, seed.Environment}
		}
		statements = append(statements,
			seedStatement{"INSERT INTO codename.secret_refs (org_id,id,secret_key,project_id,environment_id,delivery_mode) VALUES ($1,$2,$3,$4,$5,'file')", scope},
			seedStatement{"INSERT INTO codename.secret_versions (org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,$4)",
				[]any{o, id, version, purpose}},
			seedStatement{"INSERT INTO codename.secret_payloads (org_id,version_id,key_id,ciphertext,purpose) VALUES ($1,$2,'rc-key',$3,$4)",
				[]any{o, version, seed.marker(label, purpose), purpose}})
	}
	seed.Secret, seed.BackupSecret, seed.SourceKey, seed.HookKey = ids["secret"], ids["backupSecret"], ids["sourceKey"], ids["hookKey"]
	seed.RegistrySecret, seed.NotifySecret, seed.ProviderKey = ids["registrySecret"], ids["notifySecret"], ids["providerKey"]
	secret(seed.Secret, ids["secretVersion"], "RC_RUNTIME", "runtime", true)
	secret(seed.BackupSecret, ids["backupVersion"], "RC_BACKUP", "backup", false)
	secret(ids["spareSecret"], ids["spareVersion"], "RC_BACKUP_SPARE", "backup", false)
	secret(seed.SourceKey, ids["sourceKeyVersion"], "RC_GITHUB_KEY", "source-key", false)
	secret(seed.HookKey, ids["hookVersion"], "RC_GITHUB_HOOK", "webhook", false)
	secret(seed.RegistrySecret, ids["registryVersion"], "RC_REGISTRY", "registry-pull", false)
	secret(seed.NotifySecret, ids["notifyVersion"], "RC_NOTIFY", "notification", false)
	secret(seed.ProviderKey, ids["providerVersion"], "RC_CLOUDFLARE", "provider-cloudflare", false)
	seed.Versions = map[string]string{"runtime": ids["secretVersion"], "backup": ids["backupVersion"], "backup-spare": ids["spareVersion"],
		"source-key": ids["sourceKeyVersion"], "webhook": ids["hookVersion"], "registry-pull": ids["registryVersion"],
		"notification": ids["notifyVersion"], "provider-cloudflare": ids["providerVersion"]}
	seed.Volume, seed.Route, seed.Host = ids["volume"], ids["route"], label+".rc.example.test"
	seed.Destination, seed.Policy, seed.Backup = ids["destination"], ids["policy"], ids["backup"]
	seed.Source, seed.Hook, seed.Channel, seed.Account, seed.Tunnel = ids["source"], ids["hook"], ids["channel"], ids["account"], ids["tunnel"]
	seed.Enrollment, seed.Token, seed.Approval = ids["enrollment"], ids["token"], ids["approval"]
	csr := []byte("rc-csr-" + label + "-" + ids["enrollment"])
	presented := sha256.Sum256(csr)
	seed.EnrollmentKey = "sha256:" + hex.EncodeToString(presented[:])
	installation := p.installation.String()
	statements = append(statements,
		seedStatement{`INSERT INTO codename.volume_claims (org_id,project_id,environment_id,id,name,server_id,size_bytes)
VALUES ($1,$2,$3,$4,$5,$6,1073741824)`, []any{o, seed.Project, seed.Environment, seed.Volume, label + "-data", app.Server}},
		// The route's group binds its edge server through a Docker target that belongs to the same group.
		seedStatement{"INSERT INTO codename.servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,$3,'{edge}','byo')",
			[]any{o, ids["edge"], label + "-edge"}},
		seedStatement{"INSERT INTO codename.targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)",
			[]any{o, ids["edgeTarget"], ids["edge"]}},
		seedStatement{"UPDATE codename.placement_groups SET edge_server_id=$3 WHERE org_id=$1 AND id=$2", []any{o, app.Group, ids["edge"]}},
		seedStatement{"INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'docker')",
			[]any{o, app.Group, ids["edgeTarget"]}},
		seedStatement{`INSERT INTO codename.routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,
dns_mode,routing_mode,selected_group_id,name) VALUES ($1,$2,$3,$4,$5,$6,$7,'http','edge','manual','single',$8,$9)`,
			[]any{o, seed.Project, seed.Environment, app.ID, app.Service, seed.Route, seed.Host, app.Group, label + "-route"}},
		seedStatement{`INSERT INTO codename.host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
VALUES ($1,$2,$3,$4,'route',1)`, []any{seed.Host, installation, o, seed.Route}},
		seedStatement{`INSERT INTO codename.backup_destinations (org_id,id,installation_id,name,endpoint,bucket,prefix,credential_version_id)
VALUES ($1,$2,$3,$4,'https://s3.example.test','rc-bucket',$5,$6)`,
			[]any{o, seed.Destination, installation, label + "-destination", label, ids["backupVersion"]}},
		seedStatement{`INSERT INTO codename.backup_policies (org_id,id,installation_id,name,destination_id,retention_days)
VALUES ($1,$2,$3,$4,$5,7)`, []any{o, seed.Policy, installation, label + "-policy", seed.Destination}},
		seedStatement{`INSERT INTO codename.backups (org_id,id,installation_id,policy_id,operation_id,phase) VALUES ($1,$2,$3,$4,$5,'Running')`,
			[]any{o, seed.Backup, installation, seed.Policy, app.Operation}},
		seedStatement{`INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,
approved_branch,private_key_version_id,webhook_secret_version_id) VALUES ($1,$2,$3,'11',$4,$5,'main',$6,$7)`,
			[]any{o, seed.Source, label + "-source", fmt.Sprint(100 + number), fmt.Sprint(200 + number),
				ids["sourceKeyVersion"], ids["hookVersion"]}},
		seedStatement{"INSERT INTO codename.source_hook_index (hook_id,org_id,source_id) VALUES ($1,$2,$3)", []any{seed.Hook, o, seed.Source}},
		seedStatement{"UPDATE codename.applications SET source_id=$3 WHERE org_id=$1 AND id=$2", []any{o, app.ID, seed.Source}},
		seedStatement{"UPDATE codename.registry_accounts SET pull_version_id=$3 WHERE org_id=$1 AND id=$2", []any{o, app.Registry, ids["registryVersion"]}},
		seedStatement{`INSERT INTO codename.notification_channels (org_id,id,name,endpoint,event_types,credential_version_id)
VALUES ($1,$2,$3,'https://hooks.example.test/rc',ARRAY['example.codename.operation.completed'],$4)`,
			[]any{o, seed.Channel, label + "-notify", ids["notifyVersion"]}},
		seedStatement{`INSERT INTO codename.provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id)
VALUES ($1,$2,$3,'cloudflare',$4,$5)`, []any{o, seed.Account, label + "-cloudflare", label + "-account", ids["providerVersion"]}},
		seedStatement{"INSERT INTO codename.tunnels (org_id,id,group_id,account_id,phase,name) VALUES ($1,$2,$3,$4,'Pending',$5)",
			[]any{o, seed.Tunnel, app.Group, seed.Account, label + "-tunnel"}},
		// The agent consumed its token and submitted a CSR and delivery key: the enrollment waits for approval.
		seedStatement{`INSERT INTO codename.enrollments (org_id,id,target_id,requested_roles,token_mac,consumed_at,csr_der,csr_fingerprint,
delivery_public_key,trust_generation,expires_at,phase)
VALUES ($1,$2,$3,'{workload}',sha256(convert_to($4,'UTF8')),now(),$5,sha256($5),sha256(convert_to($6,'UTF8')),1,
now()+interval '1 hour','Pending')`,
			[]any{o, seed.Enrollment, app.Target, ids["enrollment"] + "-token", csr, ids["enrollment"] + "-delivery"}},
		seedStatement{`INSERT INTO codename.api_tokens (org_id,id,issued_by,kind,scope_names,credential_generation,trust_generation,expires_at)
VALUES ($1,$2,$3,'pat','{inventory:read}',1,1,now()+interval '1 hour')`, []any{o, seed.Token, seed.User}},
		seedStatement{`INSERT INTO codename.approvals (org_id,id,plan_id,plan_digest,expires_at)
SELECT org_id,$3,id,plan_digest,now()+interval '1 hour' FROM codename.change_plans WHERE org_id=$1 AND id=$2`,
			[]any{o, app.Plan, seed.Approval}})
	return seed, p.execute(statements)
}

func (p *controlPlane) execute(statements []seedStatement) error {
	tx, err := p.admin.Begin(p.ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(p.ctx) }()
	for index, statement := range statements {
		if _, err := tx.Exec(p.ctx, statement.query, statement.args...); err != nil {
			return fmt.Errorf("tenant statement %d: %w", index, err)
		}
	}
	return tx.Commit(p.ctx)
}

// tenantSnapshot is what an attack must leave untouched: every row of the victim organization, the row count of each
// table of the attacking organization, and the installation's owner, users and memberships. Two tables of the attacking
// organization are left out of the counts: audit_events, since refusals are audited there, and rate_buckets, since the
// AI request meters count every AI request, refused ones included.
type tenantSnapshot struct {
	victim       map[string]string
	own          map[string]int64
	installation string
}

// orgTables lists the base tables that carry an org_id column.
func (p *controlPlane) orgTables() ([]string, error) {
	rows, err := p.admin.Query(p.ctx, `SELECT c.table_name FROM information_schema.columns c
JOIN information_schema.tables t ON t.table_schema=c.table_schema AND t.table_name=c.table_name AND t.table_type='BASE TABLE'
WHERE c.table_schema='codename' AND c.column_name='org_id' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (p *controlPlane) snapshot(tables []string, victim, own string) (tenantSnapshot, error) {
	state := tenantSnapshot{victim: map[string]string{}, own: map[string]int64{}}
	for _, table := range tables {
		name := pgx.Identifier{"codename", table}.Sanitize()
		var digest string
		var count int64
		err := p.admin.QueryRow(p.ctx, `SELECT COALESCE(md5(string_agg(row_to_json(t)::text, ',' ORDER BY row_to_json(t)::text)),''),
(SELECT count(*) FROM `+name+` WHERE org_id=$2) FROM `+name+` t WHERE org_id=$1`, victim, own).Scan(&digest, &count)
		if err != nil {
			return state, fmt.Errorf("%s: %w", table, err)
		}
		state.victim[table] = digest
		if table != "audit_events" && table != "rate_buckets" {
			state.own[table] = count
		}
	}
	err := p.admin.QueryRow(p.ctx, `SELECT md5(concat_ws('|',
(SELECT string_agg(row_to_json(o)::text, ',' ORDER BY o.installation_id) FROM codename.installation_owners o),
(SELECT string_agg(concat_ws(',',u.id,u.account_name,u.credential_generation,u.disabled_at), ',' ORDER BY u.id) FROM codename.users u),
(SELECT string_agg(row_to_json(m)::text, ',' ORDER BY m.org_id, m.user_id) FROM codename.memberships m)))`).Scan(&state.installation)
	return state, err
}

// resetMeters empties the request buckets of org. The subtests share one AI token, and its per-minute meters count
// refused requests too, so each subtest starts with the full allowance instead of what earlier subtests left.
func (p *controlPlane) resetMeters(org string) error {
	_, err := p.admin.Exec(p.ctx, "DELETE FROM codename.rate_buckets WHERE org_id=$1", org)
	return err
}

// changes names what differs between two snapshots.
func (s tenantSnapshot) changes(after tenantSnapshot) []string {
	var changed []string
	for _, table := range slices.Sorted(maps.Keys(s.victim)) {
		if s.victim[table] != after.victim[table] {
			changed = append(changed, "victim "+table)
		}
	}
	for _, table := range slices.Sorted(maps.Keys(s.own)) {
		if s.own[table] != after.own[table] {
			changed = append(changed, fmt.Sprintf("own %s %d→%d", table, s.own[table], after.own[table]))
		}
	}
	if s.installation != after.installation {
		changed = append(changed, "installation owners, users or memberships")
	}
	return changed
}
