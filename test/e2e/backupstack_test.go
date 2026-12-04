//go:build linux && integration

package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/testkit"
)

// The owner's backup journey on the full stack, as the backup documentation walks it: the owner seals the storage
// credentials and sets the destination and policy over REST with MFA, the installation host's root registers the
// checkpoint destination and runs the local executor once for each backup call, and the worker hands the call to the
// executor over the executor socket. The fixture prepares only what the documentation leaves to the root.

const (
	// backupInputs is where the installation host's root keeps the checkpoint and backup commands' inputs: root's,
	// 0700. The stack's etc/backup stands for it.
	backupInputs = keysDirectory + "/backup"
	// postgresTools holds pg_dump and pg_restore in the pinned PostgreSQL image the executor runs in.
	postgresTools = "/usr/lib/postgresql/18/bin"
	// ownPrefix is the object prefix of the owner's destination.
	ownPrefix = "own"
	// backupPatience bounds each wait of the journey: an operation, a backup run or its verification.
	backupPatience = 3 * time.Minute
)

// finishedPhases are the operation phases after which an operation does no more work.
var finishedPhases = []string{"Succeeded", "Failed", "Cancelled", "PartiallyApplied", "Held"}

// checkpointEnd is what checkpoint destination verify prints when the checkpoint store and the database agree.
var checkpointEnd = regexp.MustCompile(`^checkpoint database=([0-9]+) remote=([0-9]+)\n$`)

// backupJourney is what the owner's backup journey left: the lab storage, the owner's project and environment, the
// owner's secret versions by purpose ("backup", "backup-spare" and "runtime"), the destination, policy and backup with
// the backup's operation, the operation that created an environment in a project outside the AI token's, the archive's
// objects, and the AI token and the inventory PAT.
type backupJourney struct {
	storage              *labStorage
	project, environment string
	versions             map[string]string
	destination, policy  string
	backup, operation    string
	outside              string
	archive              []string
	ai, reader           string
}

// changePlan is the part of a change plan reply the journey applies a plan by.
type changePlan struct {
	Metadata struct {
		UID         string `json:"uid"`
		Org         string `json:"org"`
		Project     string `json:"project"`
		Environment string `json:"environment"`
	} `json:"metadata"`
	Spec struct {
		SubjectRef struct {
			UID string `json:"uid"`
		} `json:"subjectRef"`
	} `json:"spec"`
	Status struct {
		Phase             string            `json:"phase"`
		Digest            string            `json:"digest"`
		RequiredApprovals []json.RawMessage `json:"requiredApprovals"`
		Conditions        []condition       `json:"conditions"`
	} `json:"status"`
}

type condition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// backupItem is the part of a backup the journey and the cells read.
type backupItem struct {
	Metadata struct {
		UID        string `json:"uid"`
		Generation int    `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		PolicyRef string `json:"policyRef"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// backupJourney runs the owner's journey. s is the view of the subtest that needs it, so what the journey starts ends
// with that subtest.
func (s *fullStack) backupJourney() *backupJourney {
	s.t.Helper()
	j := &backupJourney{storage: s.startStorage(), versions: map[string]string{}}
	l := j.storage
	// The writer may also delete, so that the storage never stands in for the prefix boundary the product keeps; the
	// checkpoint credentials may not, as the checkpoint documentation asks; the reader only reads.
	writer := l.addUser(s.t, "writer", storagePolicy{bucket: backupBucket, objects: []string{"s3:PutObject", "s3:GetObject", "s3:DeleteObject"}, list: true})
	spare := l.addUser(s.t, "spare", storagePolicy{bucket: backupBucket, objects: []string{"s3:PutObject", "s3:GetObject"}, list: true})
	reader := l.addUser(s.t, "reader", storagePolicy{bucket: backupBucket, objects: []string{"s3:GetObject"}, list: true})
	checkpoint := l.addUser(s.t, "checkpoint", storagePolicy{bucket: checkpointBucket, objects: []string{"s3:PutObject", "s3:GetObject"}, list: true})

	j.project, j.environment, _ = s.ownProject("rc-backup")
	_, _, j.outside = s.ownProject("rc-outside")
	runtime := rand.Text() + rand.Text()
	s.canary("runtime secret value", []byte(runtime))
	j.versions["backup"] = s.setSecret("RC_BACKUP", "backup", credentialValue(s.t, writer), nil)
	j.versions["backup-spare"] = s.setSecret("RC_BACKUP_SPARE", "backup", credentialValue(s.t, spare), nil)
	j.versions["runtime"] = s.setSecret("RC_RUNTIME", "runtime", runtime, map[string]any{"projectRef": j.project, "environmentRef": j.environment})
	for _, value := range []string{writer.SecretKey, spare.SecretKey, runtime} {
		var stored int
		require(s.t, s.admin.QueryRow(s.ctx, "SELECT count(*) FROM codename.secret_payloads WHERE org_id=$1 AND position($2::bytea IN ciphertext) > 0",
			s.org, []byte(value)).Scan(&stored))
		if stored > 0 {
			s.t.Fatalf("%d sealed payloads carry %s in plaintext", stored, runSecrets.label([]byte(value)))
		}
	}

	name := fresh("rc-destination")
	s.applied("the destination", s.plan(s.t, "/api/v1/backup-destinations/plan", destinationPlan(name, l.endpoint(), ownPrefix, j.versions["backup"])))
	j.destination = s.named("/api/v1/backup-destinations", name)
	rehearsal := "cn_rehearsal_" + strings.ToLower(rand.Text()[:10])
	recipient := s.placeBackupInputs(j, rehearsal, writer, reader, checkpoint)
	s.checkpointDestination(l)
	destinationVerified(s.t, s.api.call(s.t, http.MethodPost, "/api/v1/backup-destinations/"+j.destination+"/verify", s.owner.session,
		map[string]any{}, nil))

	name = fresh("rc-policy")
	s.applied("the policy", s.plan(s.t, "/api/v1/backup-policies/plan", policyPlan(name, s.installation.String(), j.destination)))
	j.policy = s.named("/api/v1/backup-policies", name)
	s.backedUp(j, recipient)
	s.sealedArchive(j)
	s.verifiedBackup(j, rehearsal)

	j.ai = s.ownerToken(map[string]any{"kind": "ai", "projectRef": j.project, "scopes": aiScopes, "toolsets": aiToolsets,
		"risk": "change", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": tokenTTL})
	j.reader = s.ownerToken(patBody())
	return j
}

// credentialValue is a storage user's key pair as a backup credential secret seals it.
func credentialValue(t *testing.T, credential storageCredential) string {
	t.Helper()
	encoded, err := json.Marshal(credential)
	require(t, err)
	return string(encoded)
}

// ownProject creates a project with one environment over REST, as the owner does before anything is scoped to them,
// and returns their UIDs with the operation that created the environment.
func (s *fullStack) ownProject(prefix string) (project, environment, operation string) {
	s.t.Helper()
	projects := "/api/v1/organizations/" + s.org + "/projects"
	name := fresh(prefix)
	s.applied("the project", s.plan(s.t, projects+"/plan", map[string]any{"name": name, "baseGeneration": 0}))
	project = s.named(projects, name)
	environments := projects + "/" + project + "/environments"
	name = fresh(prefix)
	_, operation = s.applied("the environment", s.plan(s.t, environments+"/plan", map[string]any{"name": name, "baseGeneration": 0}))
	return project, s.named(environments, name), operation
}

// setSecret seals a secret value over REST, as codename secret set --from-stdin does, and returns the version the
// applied plan created, which the stored versions of the plan's secret show.
func (s *fullStack) setSecret(key, purpose, value string, scope map[string]any) string {
	s.t.Helper()
	body := map[string]any{"baseGeneration": 0, "key": key, "purpose": purpose, "value": value}
	maps.Copy(body, scope)
	plan, _ := s.applied("the "+purpose+" secret", s.plan(s.t, "/api/v1/organizations/"+s.org+"/secret-refs/value/plan", body))
	var version string
	require(s.t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.secret_versions
WHERE org_id=$1 AND secret_id=$2 AND purpose=$3 AND revoked_at IS NULL ORDER BY version_no DESC LIMIT 1`,
		s.org, plan.Spec.SubjectRef.UID, purpose).Scan(&version))
	return version
}

// named is the UID of the item with the given name on the first page of one of the owner's collections. Most
// collections list resources with metadata; the backup destinations list summaries with the UID and name at the top.
func (s *fullStack) named(path, name string) string {
	s.t.Helper()
	var page struct {
		Items []struct {
			UID      string `json:"uid"`
			Name     string `json:"name"`
			Metadata struct {
				UID  string `json:"uid"`
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	decode(s.t, s.api.call(s.t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "list "+path, &page)
	for _, item := range page.Items {
		switch name {
		case item.Metadata.Name:
			return item.Metadata.UID
		case item.Name:
			return item.UID
		}
	}
	s.t.Fatalf("%s lists no %s", path, name)
	return ""
}

// applied applies a plan the owner created as the CLI does: with the plan's digest in If-Match and, when the plan's
// conditions ask for one, the owner's step-up proof for applyChangePlan bound to the plan's digest, subject and scope.
// It waits for the plan's operation to succeed and returns the plan with the operation's UID.
func (s *fullStack) applied(what string, reply apiReply) (changePlan, string) {
	s.t.Helper()
	var plan changePlan
	decode(s.t, reply, http.StatusCreated, what+" plan", &plan)
	if plan.Status.Phase != "Ready" || len(plan.Status.RequiredApprovals) > 0 {
		s.t.Fatalf("%s plan %s is %s and needs %d approvals", what, plan.Metadata.UID, plan.Status.Phase, len(plan.Status.RequiredApprovals))
	}
	headers := idempotent()
	headers["If-Match"] = reply.etag
	if slices.ContainsFunc(plan.Status.Conditions, func(c condition) bool { return c.Type == "ApplyStepUpRequired" && c.Status == "True" }) {
		digest, err := requestproof.ApplyDigest(plan.Status.Digest, "")
		require(s.t, err)
		intent := map[string]string{"operation": "applyChangePlan", "targetRef": plan.Spec.SubjectRef.UID, "requestDigest": "sha256:" + digest.String()}
		for name, value := range map[string]string{"orgRef": plan.Metadata.Org, "projectRef": plan.Metadata.Project,
			"environmentRef": plan.Metadata.Environment} {
			if value != "" {
				intent[name] = value
			}
		}
		headers["Codename-Step-Up"] = s.prove(intent)
	}
	var operation struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	decode(s.t, s.api.call(s.t, http.MethodPost, "/api/v1/change-plans/"+plan.Metadata.UID+"/apply", s.owner.session, map[string]any{}, headers),
		http.StatusAccepted, "apply "+what, &operation)
	s.succeeded(what, operation.Metadata.UID)
	return plan, operation.Metadata.UID
}

// prove returns the owner's one-use step-up proof for an intent and keeps it as a canary. The TOTP code comes first:
// waiting for the next TOTP window must not age the challenge.
func (s *fullStack) prove(intent map[string]string) string {
	s.t.Helper()
	code := s.owner.totp.code(s.t)
	var challenge struct {
		ChallengeID string `json:"challengeId"`
	}
	decode(s.t, s.api.call(s.t, http.MethodPost, "/api/v1/auth/step-up/challenge", s.owner.session, intent, nil), http.StatusOK,
		"step-up challenge for "+intent["operation"], &challenge)
	var proof struct {
		Proof string `json:"proof"`
	}
	decode(s.t, s.api.call(s.t, http.MethodPost, "/api/v1/auth/step-up/verify", s.owner.session,
		map[string]string{"challengeId": challenge.ChallengeID, "totp": code}, nil), http.StatusOK, "step-up verify", &proof)
	s.canary("step-up proof", []byte(proof.Proof))
	return proof.Proof
}

// poll checks a condition every half second until it holds. It fails after the backup patience, and at once when the
// worker, which runs every operation the journey waits for, stopped.
func (s *fullStack) poll(what string, done func() bool) {
	s.t.Helper()
	deadline := time.Now().Add(backupPatience)
	for !done() {
		if time.Now().After(deadline) {
			s.t.Fatalf("waiting for %s: not reached in %s", what, backupPatience)
		}
		if !s.running("worker") {
			s.t.Fatalf("waiting for %s: the worker stopped: %s", what, redacted(s.logs("worker")))
		}
		select {
		case <-time.After(500 * time.Millisecond):
		case <-s.ctx.Done():
			s.t.Fatalf("waiting for %s: %v", what, s.ctx.Err())
		}
	}
}

// succeeded waits for an operation to finish and requires that it succeeded.
func (s *fullStack) succeeded(what, uid string) {
	s.t.Helper()
	var phase string
	s.poll(what+" operation "+uid, func() bool {
		var operation struct {
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		}
		decode(s.t, s.api.call(s.t, http.MethodGet, "/api/v1/operations/"+uid, s.owner.session, nil, nil), http.StatusOK, "read the "+what+" operation",
			&operation)
		phase = operation.Status.Phase
		return slices.Contains(finishedPhases, phase)
	})
	if phase != "Succeeded" {
		s.t.Fatalf("%s operation %s ended %s", what, uid, phase)
	}
}

// placeBackupInputs has the installation host's root place the checkpoint and backup commands' inputs in its backup
// directory: the credential file the checkpoint and backup commands share, the checkpoint credentials the checkpoint
// command reads on standard input, the archive's Ed25519 signing key and its public half in hexadecimal, the offline
// age recovery identity, the independent read credentials, and the rehearsal database's DSN with its libpq passfile.
// Each file is root's 0400 but the passfile, which libpq takes at 0600. The recovery identity's public recipient, the
// one input the backup run takes as an argument, is returned.
func (s *fullStack) placeBackupInputs(j *backupJourney, rehearsal string, writer, reader, checkpoint storageCredential) string {
	s.t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(s.t, err)
	signing := []byte(hex.EncodeToString(private))
	s.canary("backup signing key", signing)
	recipient, identity, err := backup.GenerateRecoveryKey()
	require(s.t, err)
	var recovery []byte
	require(s.t, identity.Reveal(func(raw []byte) error { recovery = bytes.Clone(raw); return nil }))
	identity.Destroy()
	s.canary("backup recovery identity", recovery)
	credential, err := json.Marshal(map[string]string{"installation": s.installation.String(), "organization": s.org,
		"destination": j.destination, "credential_version": j.versions["backup"], "endpoint": j.storage.endpoint(), "bucket": backupBucket,
		"prefix": ownPrefix, "region": writer.Region, "access_key_id": writer.AccessKeyID, "secret_key": writer.SecretKey})
	require(s.t, err)
	dsn, passfile := s.rehearsalDatabase(rehearsal)
	files := map[string][]byte{"credential.json": credential, "checkpoint.json": []byte(credentialValue(s.t, checkpoint)),
		"signing.key": signing, "verify.pub": []byte(hex.EncodeToString(public)), "recovery.key": recovery,
		"reader.json": []byte(credentialValue(s.t, reader)), "rehearsal.dsn": dsn, "rehearsal.passfile": passfile}
	staged := filepath.Join(s.dir, "install", "backup")
	require(s.t, os.MkdirAll(staged, 0o700))
	for name, data := range files {
		require(s.t, os.WriteFile(filepath.Join(staged, name), data, 0o600))
	}
	const script = `umask 077; mkdir -m 0700 /etc/codename/backup; cp /in/* /etc/codename/backup/; chmod 0400 /etc/codename/backup/*; ` +
		`chmod 0600 /etc/codename/backup/rehearsal.passfile`
	s.expectPrinted("placing the backup inputs", s.rootCommand("placing the backup inputs", "--rm", "--network", "none", "--user", "0:0",
		"-v", filepath.Join(s.dir, "etc")+":"+keysDirectory, "-v", staged+":/in:ro", "--entrypoint", "/bin/sh", testkit.OCIImage, "-ec", script), "")
	require(s.t, os.RemoveAll(staged))
	return recipient
}

// rehearsalDatabase prepares the empty database a backup verification restores into and returns its passwordless DSN
// with the libpq passfile that holds the password. The database is in the stack's PostgreSQL server, the lab's only
// one. The shipped database preparation revokes PUBLIC access to the target database and public schema, and grants
// CREATE to codename_migrator for pg_restore. Its session login is the server's administrator, which may SET ROLE
// codename_migrator. The installation already uses the sole migrator membership allowed by the product's preflight.
// The database is dropped when the test ends.
func (s *fullStack) rehearsalDatabase(name string) (dsn, passfile []byte) {
	s.t.Helper()
	config := s.admin.Config()
	s.canary("database administrator password", []byte(config.Password))
	database := pgx.Identifier{name}.Sanitize()
	_, err := s.admin.Exec(s.ctx, "CREATE DATABASE "+database+" TEMPLATE template0")
	require(s.t, err)
	s.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := s.admin.Exec(ctx, "DROP DATABASE IF EXISTS "+database+" WITH (FORCE)"); err != nil {
			s.t.Errorf("drop the rehearsal database: %s", redacted(err.Error()))
		}
	})
	target := s.server
	target.User, target.Path = url.UserPassword(config.User, config.Password), "/"+name
	conn, err := pgx.Connect(s.ctx, target.String())
	require(s.t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	_, err = conn.Exec(s.ctx, testkit.PostgresRoleSQL(s.t, "../../db", name, false))
	require(s.t, err)
	target.User, target.Path = url.User(config.User), "/"+name
	// The passfile line is the one the database preparation writes for the backup login: libpq's escapes, port 5432
	// when the address names none.
	port := cmp.Or(target.Port(), "5432")
	escape := strings.NewReplacer(`\`, `\\`, ":", `\:`)
	line := strings.Join([]string{escape.Replace(target.Hostname()), port, escape.Replace(name), escape.Replace(config.User),
		escape.Replace(config.Password)}, ":")
	return []byte(target.String()), []byte(line + "\n")
}

// checkpointDestination has the installation host's root register the checkpoint destination and confirm it, as the
// backup documentation orders before the first backup: codename-server checkpoint destination set reads the
// checkpoint credentials on standard input, checks them apart from the backup credentials, writes a probe and copies
// the checkpoint chain; verify compares the stored chain's end with the database's. verify runs again while the worker
// replicates a checkpoint the database gained in between.
func (s *fullStack) checkpointDestination(l *labStorage) {
	s.t.Helper()
	// The checkpoint command hands the credential file to the worker's account by name.
	passwd := fmt.Sprintf("root:x:0:0:root:/root:/bin/sh\ncodename-worker:x:%d:%d::/nonexistent:/bin/false\n", workerUID, workerUID)
	require(s.t, os.WriteFile(filepath.Join(s.dir, "install", "passwd"), []byte(passwd), 0o644))
	printed, err := s.checkpointCommand(backupInputs+"/checkpoint.json", "set", "--backup-credential-file", backupInputs+"/credential.json",
		"--endpoint", l.endpoint(), "--bucket", checkpointBucket, "--organization", s.org)
	if err != nil {
		s.t.Fatalf("checkpoint destination set failed: %v; its output: %s", err, withheld(printed))
	}
	s.expectPrinted("checkpoint destination set", printed, "")
	for attempt := 1; ; attempt++ {
		printed, err = s.checkpointCommand("/dev/null", "verify", "--backup-credential-file", backupInputs+"/credential.json")
		if match := checkpointEnd.FindSubmatch(printed); err == nil && match != nil && bytes.Equal(match[1], match[2]) {
			s.t.Logf("체크포인트 목적지 등록·확인(root, checkpoint destination set·verify): %s", strings.TrimSpace(string(printed)))
			return
		}
		if attempt == 3 {
			s.t.Fatalf("checkpoint destination verify: %v; its output: %s", err, withheld(printed))
		}
		time.Sleep(2 * time.Second)
	}
}

// checkpointCommand runs codename-server checkpoint destination as the installation host's root: in the role
// network's namespace, which reaches the database and the lab storage, with the installation's /etc/codename, the
// recovery login's DSN, an account file that names the worker's account, the lab CA and standard input from input.
func (s *fullStack) checkpointCommand(input, verb string, flags ...string) ([]byte, error) {
	args := append(append([]string{"run"}, labelOptions(s.labels)...), "--rm", "--network", "container:"+s.container(roleNetworkRole),
		"--user", "0:0", "-v", filepath.Join(s.dir, "etc")+":"+keysDirectory, "-v", filepath.Join(s.dir, "db")+":/db:ro",
		"-v", filepath.Join(s.dir, "install", "passwd")+":/etc/passwd:ro", "-v", s.binary("codename-server")+":/codename-server:ro")
	args = append(append(args, s.lab.trust()...), "-e", "CODENAME_INSTALLATION_ID="+s.installation.String(),
		"-e", "CODENAME_RECOVERY_DATABASE_DSN_FILE=/db/initial/recovery.dsn", "--entrypoint", "/bin/sh", testkit.OCIImage, "-ec",
		`input=$1; shift; exec /codename-server checkpoint destination "$@" < "$input"`, "checkpoint", input, verb)
	return execargv.RunProductFixtureDocker(s.ctx, append(args, flags...)...)
}

// destinationVerified requires a destination verification's answer: 200 with read and write verified.
func destinationVerified(t *testing.T, reply apiReply) {
	t.Helper()
	var verified struct {
		CheckedAt  string      `json:"checkedAt"`
		Conditions []condition `json:"conditions"`
	}
	decode(t, reply, http.StatusOK, "verify the backup destination", &verified)
	if verified.CheckedAt == "" || !slices.Contains(verified.Conditions, condition{Type: "StorageAccess", Status: "True", Reason: "ReadWriteVerified"}) {
		t.Fatalf("the destination verification answered %s", truncated(reply.body))
	}
}

// startExecutor starts the local root executor for one backup call, as the installation host's root runs
// codename-server backup run or verify: in the role network's namespace, which reaches the database and the lab
// storage, with the executor socket directory, the backup inputs read-only, a private scratch directory and the lab
// CA. It returns once the executor's socket for the call is armed; the executor serves that one call and ends.
func (s *fullStack) startExecutor(role, mode string, mounts []string, flags ...string) {
	s.t.Helper()
	s.removeOnCleanup(role)
	args := []string{"-d", "--name", s.container(role), "--network", "container:" + s.container(roleNetworkRole), "--user", "0:0",
		"--security-opt", "no-new-privileges", "--tmpfs", "/var/lib/postgresql", "--tmpfs", "/scratch:mode=0700",
		"-v", filepath.Join(s.dir, "run", "backup") + ":/run/codename/backup", "-v", filepath.Join(s.dir, "etc", "backup") + ":" + backupInputs + ":ro",
		"-v", s.binary("codename-server") + ":/codename-server:ro"}
	args = append(append(append(args, mounts...), s.lab.trust()...), "--entrypoint", "/codename-server", verifyPeerImage, "backup", mode,
		"--socket", executorSocket, "--worker-uid", strconv.Itoa(workerUID), "--backup-credential-file", backupInputs+"/credential.json",
		"--scratch", "/scratch")
	s.run(append(args, flags...)...)
	call := map[string]string{"run": "create", "verify": "verify"}[mode]
	socket := filepath.Join(s.dir, "run", "backup", "executor."+call)
	s.wait("the executor's "+call+" socket", role, func() bool {
		info, err := os.Lstat(socket)
		return err == nil && info.Mode()&os.ModeSocket != 0
	})
}

// executorEnded waits for an executor to end after its call, requires exit code 0 and an output without credentials,
// and removes it.
func (s *fullStack) executorEnded(role string) {
	s.t.Helper()
	s.poll("the "+role+" container to end", func() bool {
		inspected := s.inspect(role)
		return inspected.State != nil && !inspected.State.Running
	})
	code, logs := s.inspect(role).State.ExitCode, s.logs(role)
	if leaks := s.leaksIn(role+" output", logs); len(leaks) > 0 {
		s.t.Fatalf("credentials leaked: %v", leaks)
	}
	if code != 0 {
		s.t.Fatalf("the %s container exited %d: %s", role, code, redacted(logs))
	}
	s.removeContainer(role)
}

// backupOf reads a backup as the owner.
func (s *fullStack) backupOf(uid string) backupItem {
	s.t.Helper()
	var item backupItem
	decode(s.t, s.api.call(s.t, http.MethodGet, "/api/v1/backups/"+uid, s.owner.session, nil, nil), http.StatusOK, "read the backup", &item)
	return item
}

// backedUp runs the first backup: the root starts the executor for one backup run with the installation's dump login,
// the archive's signing key and recovery recipient and the installation's key files, and the owner applies a backup of
// the policy with MFA. The worker hands the run to the executor once the executor's socket is armed.
func (s *fullStack) backedUp(j *backupJourney, recipient string) {
	s.t.Helper()
	mounts := append([]string{"-v", filepath.Join(s.dir, "db") + ":" + databaseDirectory + ":ro"}, s.keyFile("secret-master.age")...)
	mounts = append(append(mounts, s.keyFile("secret-keys.json")...), s.keyFile("secret-recipients.json")...)
	s.startExecutor("executor-run", "run", mounts, "--dsn-file", roleDSNFile("backup"), "--passfile", databaseDirectory+"/initial/backup.passfile",
		"--postgres-tool", postgresTools+"/pg_dump", "--signing-key-file", backupInputs+"/signing.key", "--recipient", recipient,
		"--key-api-uid", strconv.Itoa(os.Geteuid()))
	var policy struct {
		Metadata struct {
			Generation int `json:"generation"`
		} `json:"metadata"`
	}
	decode(s.t, s.api.call(s.t, http.MethodGet, "/api/v1/backup-policies/"+j.policy, s.owner.session, nil, nil), http.StatusOK, "read the policy", &policy)
	_, j.operation = s.applied("the backup", s.plan(s.t, "/api/v1/backups/plan", map[string]any{"policyRef": j.policy,
		"baseGeneration": policy.Metadata.Generation}))
	var page struct {
		Items []backupItem `json:"items"`
	}
	decode(s.t, s.api.call(s.t, http.MethodGet, "/api/v1/backups", s.owner.session, nil, nil), http.StatusOK, "list backups", &page)
	for _, item := range page.Items {
		if item.Spec.PolicyRef == j.policy {
			j.backup = item.Metadata.UID
		}
	}
	if j.backup == "" {
		s.t.Fatalf("no backup of the policy %s is listed", j.policy)
	}
	if phase := s.backupOf(j.backup).Status.Phase; phase != "Succeeded" {
		s.t.Fatalf("the backup %s is %s after its operation succeeded", j.backup, phase)
	}
	s.executorEnded("executor-run")
}

// sealedArchive reads what the backup left in the lab storage: every object lies under the destination's prefix and
// carries no credential the fixture handled and no plaintext mark of a PostgreSQL dump, and the checkpoint bucket holds
// only the installation's checkpoints, under the installation's prefix.
func (s *fullStack) sealedArchive(j *backupJourney) {
	s.t.Helper()
	for key, data := range j.storage.contents(s.t, backupBucket) {
		if !strings.HasPrefix(key, ownPrefix+"/") {
			s.t.Errorf("the backup bucket holds %s outside the destination's prefix %s/", key, ownPrefix)
		}
		if leaks := s.leaksIn("backup object "+key, append([]byte(key+"\n"), data...)); len(leaks) > 0 {
			s.t.Errorf("credentials leaked: %v", leaks)
		}
		for _, mark := range []string{"PGDMP", "CREATE TABLE", "CREATE SCHEMA"} {
			if bytes.Contains(data, []byte(mark)) {
				s.t.Errorf("backup object %s carries %q in plaintext", key, mark)
			}
		}
		if !strings.HasPrefix(key, ownPrefix+"/probes/") {
			j.archive = append(j.archive, key)
		}
	}
	checkpoints := j.storage.contents(s.t, checkpointBucket)
	for key, data := range checkpoints {
		if !strings.HasPrefix(key, "codename/"+s.installation.String()+"/") {
			s.t.Errorf("the checkpoint bucket holds %s outside the installation's prefix", key)
		}
		if leaks := s.leaksIn("checkpoint object "+key, append([]byte(key+"\n"), data...)); len(leaks) > 0 {
			s.t.Errorf("credentials leaked: %v", leaks)
		}
	}
	if len(j.archive) == 0 || len(checkpoints) == 0 {
		s.t.Errorf("the lab storage holds archive objects %v and %d checkpoint objects", j.archive, len(checkpoints))
	}
	if s.t.Failed() {
		s.t.FailNow()
	}
	slices.Sort(j.archive)
	s.t.Logf("백업 실행: 실행기 종료 0, 백업 Succeeded, 버킷 객체 %v 모두 접두사 %s/ 아래·평문 덤프 표지와 카나리 없음, 체크포인트 객체 %d개 설치 접두사 아래",
		j.archive, ownPrefix, len(checkpoints))
}

// verifiedBackup verifies the backup as the backup documentation has the root rehearse it: the root starts the
// executor for one verification with the independent read credentials, the offline recovery identity, the public
// verification key, the rehearsal database and an empty directory for the rehearsed key files, and the owner applies a
// verification of the backup with MFA. The executor restores the archive into the rehearsal database, which then holds
// this installation.
func (s *fullStack) verifiedBackup(j *backupJourney, rehearsal string) {
	s.t.Helper()
	s.startExecutor("executor-verify", "verify", []string{"--tmpfs", "/restore-keys:mode=0755", "-v", filepath.Join(s.dir, "recovery") + ":/recovery:ro"},
		"--dsn-file", backupInputs+"/rehearsal.dsn", "--passfile", backupInputs+"/rehearsal.passfile",
		"--postgres-tool", postgresTools+"/pg_restore", "--read-credential-file", backupInputs+"/reader.json",
		"--recovery-key-file", backupInputs+"/recovery.key", "--verification-key-file", backupInputs+"/verify.pub",
		"--key-api-uid", strconv.Itoa(os.Geteuid()), "--key-restore-dir", "/restore-keys", "--master-key-file", "/recovery/master.age")
	s.applied("the backup verification", s.plan(s.t, "/api/v1/backups/"+j.backup+"/verify/plan",
		map[string]any{"baseGeneration": s.backupOf(j.backup).Metadata.Generation}))
	if phase := s.backupOf(j.backup).Status.Phase; phase != "Verified" {
		s.t.Fatalf("the backup %s is %s after its verification succeeded", j.backup, phase)
	}
	s.executorEnded("executor-verify")
	config := s.admin.Config()
	target := s.server
	target.User, target.Path = url.UserPassword(config.User, config.Password), "/"+rehearsal
	conn, err := pgx.Connect(s.ctx, target.String())
	require(s.t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	var restored bool
	require(s.t, conn.QueryRow(s.ctx, "SELECT EXISTS (SELECT FROM codename.installations WHERE id=$1)", s.installation.String()).Scan(&restored))
	if !restored {
		s.t.Fatal("the rehearsal database does not hold the installation after the verification")
	}
	s.t.Log("백업 검증: 실행기 종료 0, 백업 Verified, 리허설 DB에 이 설치 복원(codename_migrator 역할로 pg_restore)")
}

// ownerToken issues a token as the owner with a step-up proof bound to the exact request body, as the CLI issues it,
// and keeps the token as a canary.
func (s *fullStack) ownerToken(body map[string]any) string {
	s.t.Helper()
	intent := map[string]string{"operation": "createToken", "orgRef": s.org, "requestDigest": "sha256:" + requestDigest(s.t, body).String()}
	if project, ok := body["projectRef"].(string); ok {
		intent["projectRef"] = project
	}
	headers := idempotent()
	headers["Codename-Step-Up"] = s.prove(intent)
	var issued struct {
		Token string `json:"token"`
	}
	decode(s.t, s.api.call(s.t, http.MethodPost, "/api/v1/organizations/"+s.org+"/tokens", s.owner.session, body, headers), http.StatusCreated,
		fmt.Sprintf("issue the %v token", body["kind"]), &issued)
	s.canary(fmt.Sprintf("%v token", body["kind"]), []byte(issued.Token))
	return issued.Token
}
