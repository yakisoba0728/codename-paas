// Package journal persists the node's effect fences and signed-report inputs.
package journal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
	_ "modernc.org/sqlite"
)

const SchemaVersion = 4

const schema = `
CREATE TABLE IF NOT EXISTS journal (
 id INTEGER PRIMARY KEY CHECK (id = 1), instance TEXT NOT NULL, agent_id TEXT NOT NULL,
 counter INTEGER NOT NULL, digest BLOB NOT NULL, previous BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS resource (
 id TEXT PRIMARY KEY, generation INTEGER NOT NULL, fence INTEGER NOT NULL, digest BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS effect (
 operation TEXT NOT NULL, step INTEGER NOT NULL, digest BLOB NOT NULL, attempt INTEGER NOT NULL,
 lease_fence INTEGER NOT NULL, resource_fence INTEGER NOT NULL, receipt INTEGER NOT NULL, resource_id TEXT NOT NULL,
 PRIMARY KEY (operation, step)
);
CREATE TABLE IF NOT EXISTS receipt (
 counter INTEGER PRIMARY KEY, digest BLOB NOT NULL, body BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS cp_evidence (
 trust INTEGER NOT NULL, resource TEXT NOT NULL, value INTEGER NOT NULL,
 checkpoint BLOB, ack BLOB, PRIMARY KEY (trust, resource)
);
CREATE TABLE IF NOT EXISTS cp_evidence_by_enrollment (
 trust INTEGER NOT NULL, enrollment INTEGER NOT NULL, resource TEXT NOT NULL, value INTEGER NOT NULL,
 checkpoint BLOB, ack BLOB, PRIMARY KEY (trust, enrollment, resource)
);
`

const appliedSchema = `
CREATE TABLE IF NOT EXISTS applied_resource (
 id TEXT PRIMARY KEY, revision TEXT NOT NULL, generation INTEGER NOT NULL,
 operation TEXT NOT NULL, step INTEGER NOT NULL, digest BLOB NOT NULL
);`

const envelopeEvidenceSchema = `
CREATE TABLE IF NOT EXISTS envelope_evidence (
 trust INTEGER NOT NULL, enrollment INTEGER NOT NULL, resource TEXT NOT NULL,
 generation INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY (trust, enrollment, resource)
);`

type Journal struct {
	db        *sql.DB
	mu        sync.Mutex
	executing map[stepKey]uint32
}

type stepKey struct {
	operation string
	step      uint32
}

func Open(ctx context.Context, path, agentID string) (*Journal, error) {
	if !filepath.IsAbs(path) || agentID == "" {
		return nil, errors.New("journal requires an absolute path and node identity")
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	j := &Journal{db: db, executing: make(map[stepKey]uint32)}
	if err := j.initialize(ctx, agentID); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return j, nil
}

func (j *Journal) initialize(ctx context.Context, agentID string) error {
	instance, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	return j.transaction(ctx, func(tx *sql.Tx) error {
		var version uint32
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if version > SchemaVersion {
			return errors.New("unsupported journal schema")
		}
		if err := migrate(ctx, tx, version, instance.String(), agentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, envelopeEvidenceSchema); err != nil {
			return err
		}
		var bound string
		if err := tx.QueryRowContext(ctx, "SELECT agent_id FROM journal WHERE id = 1").Scan(&bound); err != nil {
			return err
		}
		if bound != agentID {
			return workcodec.ErrJournalDiverged
		}
		return nil
	})
}

func migrate(ctx context.Context, tx *sql.Tx, version uint32, instance, agentID string) error {
	if version == 0 {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO journal VALUES (1, ?, ?, 0, zeroblob(32), zeroblob(32))", instance, agentID); err != nil {
			return err
		}
	}
	if version < 2 {
		if _, err := tx.ExecContext(ctx, appliedSchema); err != nil {
			return err
		}
	}
	if version < 3 {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE applied_resource ADD COLUMN ordinal TEXT NOT NULL DEFAULT '0'"); err != nil {
			return err
		}
	}
	if version < 4 {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE effect ADD COLUMN run_build INTEGER"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "PRAGMA user_version = 4")
		return err
	}
	return nil
}

func (j *Journal) Close() error { return j.db.Close() }

func (j *Journal) transaction(ctx context.Context, apply func(*sql.Tx) error) error {
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := apply(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (j *Journal) Snapshot(ctx context.Context) (s workcodec.JournalHead, err error) {
	err = j.db.QueryRowContext(ctx, "SELECT instance, counter, digest, previous FROM journal WHERE id = 1").
		Scan(&s.Instance, &s.Counter, &s.Digest, &s.Previous)
	return s, err
}

type effect struct {
	digest                             []byte
	attempt                            uint32
	leaseFence, resourceFence, receipt uint64
}

func lookupEffect(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope) (e effect, err error) {
	err = tx.QueryRowContext(ctx, "SELECT digest, attempt, lease_fence, resource_fence, receipt FROM effect WHERE operation = ? AND step = ?", work.OperationId, work.Step).
		Scan(&e.digest, &e.attempt, &e.leaseFence, &e.resourceFence, &e.receipt)
	return e, err
}

func checkResource(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope) error {
	var generation, fence uint64
	var digest []byte
	err := tx.QueryRowContext(ctx, "SELECT generation, fence, digest FROM resource WHERE id = ?", work.ResourceId).
		Scan(&generation, &fence, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if work.ResourceGeneration < generation || work.ResourceFence < fence ||
		(work.ResourceGeneration == generation && work.ResourceFence == fence && !bytes.Equal(digest, work.WorkDigest)) {
		return workcodec.ErrWorkFenced
	}
	return nil
}

func (j *Journal) Accept(ctx context.Context, work *workcodec.SignedEnvelope, keyID string) (receipt *workcodec.Receipt, fresh bool, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	key := stepKey{work.OperationId, work.Step}
	err = j.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		receipt, fresh, err = accept(ctx, tx, work, keyID, j.executing[key] != 0)
		if err != nil {
			return err
		}
		return confirmEnvelope(ctx, tx, work)
	})
	if fresh && err == nil {
		j.executing[key] = work.Attempt
	}
	return receipt, fresh && err == nil, err
}

func accept(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope, keyID string, executing bool) (*workcodec.Receipt, bool, error) {
	if err := checkResource(ctx, tx, work); err != nil {
		return nil, false, err
	}
	e, err := lookupEffect(ctx, tx, work)
	if err == nil {
		return existing(ctx, tx, work, keyID, e, executing)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	if err := checkUnresolved(ctx, tx, work); err != nil {
		return nil, false, err
	}
	if work.Attempt == 0 {
		return nil, false, workcodec.ErrWorkFenced
	}
	result := newReceipt(work)
	result.ReceiptPhase = workcodec.Accepted
	if err := storeEffect(ctx, tx, work, keyID, result); err != nil {
		return nil, false, err
	}
	return result, true, nil
}

func checkUnresolved(ctx context.Context, tx *sql.Tx, envelope *workcodec.SignedEnvelope) error {
	var counter uint64
	err := tx.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(receipt), 0) FROM effect WHERE resource_id = ? AND (operation != ? OR step != ?)",
		envelope.ResourceId, envelope.OperationId, envelope.Step).Scan(&counter)
	if err != nil || counter == 0 {
		return err
	}
	last, err := receiptAt(ctx, tx, counter)
	if err != nil {
		return err
	}
	if last.ReceiptPhase == workcodec.Accepted || last.ReceiptPhase == workcodec.ResultUnknown {
		return workcodec.ErrWorkFenced
	}
	return nil
}

func existing(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope, keyID string, e effect, executing bool) (*workcodec.Receipt, bool, error) {
	if !bytes.Equal(e.digest, work.WorkDigest) || work.Attempt < e.attempt || work.Attempt-e.attempt > 1 ||
		work.LeaseFence < e.leaseFence || work.ResourceFence < e.resourceFence {
		return nil, false, workcodec.ErrWorkFenced
	}
	result, err := receiptAt(ctx, tx, e.receipt)
	if err != nil {
		return nil, false, err
	}
	retry := work.Attempt > e.attempt
	if executing && retry {
		return nil, false, workcodec.ErrWorkFenced
	}
	switch result.ReceiptPhase {
	case workcodec.Accepted:
		if executing || workcodec.IsRunBuild(work) {
			if retry {
				return nil, false, workcodec.ErrWorkFenced
			}
			break
		}
		result.ReceiptPhase, result.Code = workcodec.ResultUnknown, workcodec.ResultUnknownCode
		if err := updateResult(ctx, tx, result, keyID); err != nil {
			return nil, false, err
		}
		fallthrough
	case workcodec.Rejected, workcodec.ResultUnknown:
		if retry {
			return acceptRetry(ctx, tx, work, keyID)
		}
	case workcodec.Completed:
		if work.ResourceFence > e.resourceFence || work.LeaseFence > e.leaseFence || work.Attempt > e.attempt {
			err = storeBinding(ctx, tx, work, e.receipt)
		}
	case workcodec.UnspecifiedReceipt:
		return nil, false, workcodec.ErrJournalDiverged
	}
	return result, false, err
}

func acceptRetry(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope, keyID string) (*workcodec.Receipt, bool, error) {
	if err := checkUnresolved(ctx, tx, work); err != nil {
		return nil, false, err
	}
	result := newReceipt(work)
	result.ReceiptPhase = workcodec.Accepted
	err := storeEffect(ctx, tx, work, keyID, result)
	return result, err == nil, err
}

func updateResult(ctx context.Context, tx *sql.Tx, r *workcodec.Receipt, keyID string) error {
	if err := appendReceipt(ctx, tx, r, keyID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE effect SET receipt = ? WHERE operation = ? AND step = ?",
		r.ReportProof.JournalCounter, r.OperationId, r.Step)
	return err
}

func newReceipt(work *workcodec.SignedEnvelope) *workcodec.Receipt {
	receipt := &workcodec.Receipt{
		OperationId: work.OperationId, Step: work.Step, Sequence: work.Sequence,
		WorkDigest: work.WorkDigest, AgentId: work.AgentId, TargetId: work.TargetId,
		TrustGeneration: work.TrustGeneration, EnrollmentGeneration: work.EnrollmentGeneration,
		LeaseFence: work.LeaseFence, ResourceGeneration: work.ResourceGeneration,
		ResourceFence: work.ResourceFence, Attempt: work.Attempt,
	}
	if work.Input.GetApplyRoute() != nil {
		receipt.ResourceIds = []string{work.ResourceId}
	}
	return receipt
}

func storeEffect(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope, keyID string, receipt *workcodec.Receipt) error {
	if err := appendReceipt(ctx, tx, receipt, keyID); err != nil {
		return err
	}
	return storeBinding(ctx, tx, work, receipt.ReportProof.JournalCounter)
}

func storeBinding(ctx context.Context, tx *sql.Tx, work *workcodec.SignedEnvelope, counter uint64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO effect
		(operation,step,digest,attempt,lease_fence,resource_fence,receipt,resource_id,run_build)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (operation, step) DO UPDATE SET attempt = excluded.attempt, lease_fence = excluded.lease_fence,
		resource_fence = excluded.resource_fence, receipt = excluded.receipt, run_build = coalesce(effect.run_build, excluded.run_build)`,
		work.OperationId, work.Step, work.WorkDigest, work.Attempt, work.LeaseFence, work.ResourceFence, counter, work.ResourceId,
		len(work.Signature) != 0 && workcodec.IsRunBuild(work))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO resource VALUES (?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET generation = excluded.generation, fence = excluded.fence, digest = excluded.digest`,
		work.ResourceId, work.ResourceGeneration, work.ResourceFence, work.WorkDigest)
	return err
}

func appendReceipt(ctx context.Context, tx *sql.Tx, receipt *workcodec.Receipt, keyID string) error {
	var counter uint64
	var previous []byte
	if err := tx.QueryRowContext(ctx, "SELECT counter, digest FROM journal WHERE id = 1").Scan(&counter, &previous); err != nil {
		return err
	}
	counter++
	receipt.ReportProof = &workcodec.ReportProof{AgentId: receipt.AgentId, KeyId: keyID, JournalCounter: counter, ReportSequence: counter}
	digest, err := workcodec.ReceiptDigest(receipt)
	if err != nil {
		return err
	}
	head := sha256.Sum256(append(slices.Clone(previous), digest[:]...))
	body, err := workcodec.Canonical(receipt)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO receipt VALUES (?, ?, ?)", counter, head[:], body); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE journal SET counter = ?, digest = ?, previous = ? WHERE id = 1", counter, head[:], previous)
	return err
}

// Finish commits a terminal result only for the exact durable acceptance.
func (j *Journal) Finish(ctx context.Context, work *workcodec.SignedEnvelope, receipt *workcodec.Receipt, keyID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	key := stepKey{work.OperationId, work.Step}
	if j.executing[key] == work.Attempt {
		defer delete(j.executing, key)
	}
	return j.transaction(ctx, func(tx *sql.Tx) error {
		e, err := lookupEffect(ctx, tx, work)
		if err != nil {
			return err
		}
		prior, err := receiptAt(ctx, tx, e.receipt)
		if err != nil {
			return err
		}
		if prior.ReceiptPhase != workcodec.Accepted || prior.Sequence != work.Sequence ||
			prior.Attempt != work.Attempt || !bytes.Equal(prior.WorkDigest, work.WorkDigest) {
			return workcodec.ErrWorkFenced
		}
		if err := storeEffect(ctx, tx, work, keyID, receipt); err != nil {
			return err
		}
		if receipt.ReceiptPhase == workcodec.Completed && !workcodec.IsRunBuild(work) {
			return storeApplied(ctx, tx, work)
		}
		return nil
	})
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func receiptAt(ctx context.Context, db queryer, counter uint64) (*workcodec.Receipt, error) {
	var body []byte
	if err := db.QueryRowContext(ctx, "SELECT body FROM receipt WHERE counter = ?", counter).Scan(&body); err != nil {
		return nil, err
	}
	receipt := new(workcodec.Receipt)
	return receipt, workcodec.Decode(body, receipt)
}

func (j *Journal) Receipt(ctx context.Context, counter uint64) (*workcodec.Receipt, error) {
	return receiptAt(ctx, j.db, counter)
}

func (j *Journal) Match(ctx context.Context, hello *workcodec.HelloResult) error {
	var digest = make([]byte, sha256.Size)
	if hello.ExpectedJournalCounter != 0 {
		err := j.db.QueryRowContext(ctx, "SELECT digest FROM receipt WHERE counter = ?", hello.ExpectedJournalCounter).Scan(&digest)
		if errors.Is(err, sql.ErrNoRows) {
			return workcodec.ErrJournalDiverged
		}
		if err != nil {
			return err
		}
	}
	if !bytes.Equal(digest, hello.ExpectedJournalDigest) || hello.LastReceiptSequence > hello.ExpectedJournalCounter {
		return workcodec.ErrJournalDiverged
	}
	for _, w := range hello.ResourceWatermarks {
		var generation uint64
		err := j.db.QueryRowContext(ctx, "SELECT generation FROM resource WHERE id = ?", w.ResourceId).Scan(&generation)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && generation < w.MaxGeneration) {
			return workcodec.ErrJournalDiverged
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func confirmEnvelope(ctx context.Context, tx *sql.Tx, envelope *workcodec.SignedEnvelope) error {
	if len(envelope.Signature) == 0 {
		return nil
	}
	header := workcodec.Clone(envelope)
	header.Input = nil
	body, err := workcodec.Canonical(header)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO envelope_evidence VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (trust, enrollment, resource) DO UPDATE SET generation=excluded.generation, body=excluded.body
		WHERE excluded.generation > envelope_evidence.generation`,
		envelope.TrustGeneration, envelope.EnrollmentGeneration, envelope.ResourceId, envelope.ResourceGeneration, body)
	return err
}

func (j *Journal) Regression(ctx context.Context, hello *workcodec.HelloResult) (*workcodec.HistoryRegression, error) {
	watermarks := make(map[string]uint64, len(hello.ResourceWatermarks))
	for _, w := range hello.ResourceWatermarks {
		watermarks[w.ResourceId] = w.MaxGeneration
	}
	watermarks[""] = hello.LastReceiptSequence
	checkpoint, err := j.checkpointRegression(ctx, hello.TrustGeneration, hello.EnrollmentGeneration, watermarks)
	if err != nil || checkpoint != nil {
		return checkpoint, err
	}
	return j.envelopeRegression(ctx, hello, watermarks)
}

func (j *Journal) checkpointRegression(ctx context.Context, trust, enrollment uint64, watermarks map[string]uint64) (*workcodec.HistoryRegression, error) {
	rows, err := j.db.QueryContext(ctx, `
SELECT resource,value,checkpoint,ack FROM cp_evidence_by_enrollment WHERE trust=? AND enrollment=?
UNION ALL
SELECT resource,value,checkpoint,ack FROM cp_evidence WHERE trust=?
ORDER BY resource`, trust, enrollment, trust)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var resource string
		var value uint64
		var checkpoint, ack []byte
		if err := rows.Scan(&resource, &value, &checkpoint, &ack); err != nil {
			return nil, err
		}
		if value > watermarks[resource] {
			proof, err := regressionEvidence(checkpoint, ack, enrollment)
			if err != nil || proof != nil {
				return proof, err
			}
		}
	}
	return nil, rows.Err()
}

func (j *Journal) envelopeRegression(ctx context.Context, hello *workcodec.HelloResult, watermarks map[string]uint64) (*workcodec.HistoryRegression, error) {
	rows, err := j.db.QueryContext(ctx, `SELECT resource, generation, body FROM envelope_evidence
		WHERE trust = ? AND enrollment = ? ORDER BY resource`, hello.TrustGeneration, hello.EnrollmentGeneration)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var resource string
		var generation uint64
		var body []byte
		if err := rows.Scan(&resource, &generation, &body); err != nil {
			return nil, err
		}
		if current, found := watermarks[resource]; !found || generation <= current {
			continue
		}
		envelope := new(workcodec.SignedEnvelope)
		if err := workcodec.Decode(body, envelope); err != nil {
			return nil, err
		}
		return workcodec.RegressionFromEnvelope(envelope), nil
	}
	return nil, rows.Err()
}

func regressionEvidence(checkpoint, ack []byte, enrollment uint64) (*workcodec.HistoryRegression, error) {
	if len(ack) != 0 {
		p := new(workcodec.ReceiptAck)
		if err := workcodec.Decode(ack, p); err != nil {
			return nil, err
		}
		if p.EnrollmentGeneration != enrollment {
			return nil, nil
		}
		return workcodec.RegressionFromAck(p), nil
	}
	p := new(workcodec.HelloResult)
	if err := workcodec.Decode(checkpoint, p); err != nil {
		return nil, err
	}
	if p.EnrollmentGeneration != enrollment {
		return nil, nil
	}
	return workcodec.RegressionFromCheckpoint(p), nil
}

func (j *Journal) ConfirmCheckpoint(ctx context.Context, hello *workcodec.HelloResult) error {
	body, err := workcodec.Canonical(hello)
	if err != nil {
		return err
	}
	return j.confirm(ctx, hello.TrustGeneration, hello.EnrollmentGeneration, hello.LastReceiptSequence, hello.ResourceWatermarks, body, nil)
}

func (j *Journal) ConfirmAck(ctx context.Context, ack *workcodec.ReceiptAck) error {
	body, err := workcodec.Canonical(ack)
	if err != nil {
		return err
	}
	return j.confirm(ctx, ack.TrustGeneration, ack.EnrollmentGeneration, ack.CommittedReportSequence, ack.ResourceWatermarks, nil, body)
}

func (j *Journal) confirm(ctx context.Context, trust, enrollment, sequence uint64, watermarks []*workcodec.Watermark, checkpoint, ack []byte) error {
	return j.transaction(ctx, func(tx *sql.Tx) error {
		put := func(resource string, value uint64) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO cp_evidence_by_enrollment VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (trust, enrollment, resource) DO UPDATE SET value=excluded.value, checkpoint=excluded.checkpoint, ack=excluded.ack
				WHERE excluded.value > cp_evidence_by_enrollment.value`, trust, enrollment, resource, value, checkpoint, ack)
			return err
		}
		if err := put("", sequence); err != nil {
			return err
		}
		for _, w := range watermarks {
			if err := put(w.ResourceId, w.MaxGeneration); err != nil {
				return err
			}
		}
		return nil
	})
}
func storeApplied(ctx context.Context, tx *sql.Tx, envelope *workcodec.SignedEnvelope) error {
	input := envelope.GetInput()
	switch {
	case input.GetEnsureRevision() != nil:
		if input.GetEnsureRevision().GetKubernetesStage() == workcodec.KubernetesPrepare {
			return nil
		}
		revision := input.GetEnsureRevision().GetRevisionId()
		if _, err := work.ParseID(revision); err != nil {
			return workcodec.ErrJournalDiverged
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO applied_resource (id, revision, generation, operation, step, digest, ordinal) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET revision=excluded.revision, generation=excluded.generation,
 operation=excluded.operation, step=excluded.step, digest=excluded.digest, ordinal=excluded.ordinal`,
			envelope.ResourceId, revision, envelope.ResourceGeneration, envelope.OperationId, envelope.Step, envelope.WorkDigest,
			strconv.FormatUint(input.GetEnsureRevision().GetRestartOrdinal(), 10))
		return err
	case input.GetRetireRevision() != nil:
		revision := input.GetRetireRevision().GetRevisionId()
		ordinal := strconv.FormatUint(input.GetRetireRevision().GetRestartOrdinal(), 10)
		_, err := tx.ExecContext(ctx, `
INSERT INTO applied_resource (id, revision, generation, operation, step, digest) VALUES (?, '', ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET revision=CASE WHEN revision = ? AND ordinal = ? THEN '' ELSE revision END,
 ordinal=CASE WHEN revision = ? AND ordinal = ? THEN '0' ELSE ordinal END,
 generation=excluded.generation, operation=excluded.operation, step=excluded.step, digest=excluded.digest`,
			envelope.ResourceId, envelope.ResourceGeneration, envelope.OperationId, envelope.Step, envelope.WorkDigest,
			revision, ordinal, revision, ordinal)
		return err
	case input.GetApplyRoute() != nil:
		_, err := tx.ExecContext(ctx, `
INSERT INTO applied_resource (id, revision, generation, operation, step, digest) VALUES (?, '', ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET generation=excluded.generation, operation=excluded.operation, step=excluded.step, digest=excluded.digest`,
			envelope.ResourceId, envelope.ResourceGeneration, envelope.OperationId, envelope.Step, envelope.WorkDigest)
		return err
	default:
		return nil
	}
}

// LastApplied reports only effects committed as successful with their journal receipt.
func (j *Journal) LastApplied(ctx context.Context, resource work.ID) (runtime.AppliedResource, error) {
	var applied runtime.AppliedResource
	var revision, operation, ordinal string
	var digest []byte
	err := j.db.QueryRowContext(ctx,
		"SELECT revision, generation, operation, step, digest, ordinal FROM applied_resource WHERE id = ?", resource.String(),
	).Scan(&revision, &applied.Generation, &operation, &applied.Step, &digest, &ordinal)
	if errors.Is(err, sql.ErrNoRows) {
		return applied, nil
	}
	if err != nil {
		return runtime.AppliedResource{}, err
	}
	applied.OperationID, err = work.ParseID(operation)
	if err != nil || len(digest) != len(work.Digest{}) {
		return runtime.AppliedResource{}, workcodec.ErrJournalDiverged
	}
	applied.RestartOrdinal, err = strconv.ParseUint(ordinal, 10, 64)
	if err != nil {
		return runtime.AppliedResource{}, workcodec.ErrJournalDiverged
	}
	if revision != "" {
		applied.RevisionID, err = work.ParseID(revision)
		if err != nil {
			return runtime.AppliedResource{}, workcodec.ErrJournalDiverged
		}
	}
	copy(applied.WorkDigest[:], digest)
	return applied, nil
}

func (j *Journal) CheckConnectorFence(ctx context.Context, envelope *workcodec.SignedEnvelope) error {
	return j.transaction(ctx, func(tx *sql.Tx) error {
		return checkResource(ctx, tx, envelope)
	})
}

// RecoverInterruptedBuilds closes accepted builder effects only after their
// containers and network state have been removed by startup recovery.
func (j *Journal) RecoverInterruptedBuilds(ctx context.Context, trust, enrollment uint64, keyID string) error {
	return j.transaction(ctx, func(tx *sql.Tx) error {
		builds, err := interruptedBuilds(ctx, tx, trust, enrollment)
		if err != nil {
			return err
		}
		for _, build := range builds {
			build.ReceiptPhase, build.Code = workcodec.Completed, string(errcode.RUN002)
			if err := updateResult(ctx, tx, build, keyID); err != nil {
				return err
			}
		}
		return nil
	})
}

func interruptedBuilds(ctx context.Context, tx *sql.Tx, trust, enrollment uint64) ([]*workcodec.Receipt, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.body, f.resource_id, f.run_build, e.body FROM effect f
		JOIN receipt r ON r.counter = f.receipt
		LEFT JOIN envelope_evidence e ON f.run_build IS NULL AND e.resource = f.resource_id AND e.trust = ? AND e.enrollment = ?
		WHERE f.run_build OR e.body IS NOT NULL ORDER BY r.counter`, trust, enrollment)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var builds []*workcodec.Receipt
	for rows.Next() {
		var body, signed []byte
		var resource string
		var runBuild sql.NullBool
		if err := rows.Scan(&body, &resource, &runBuild, &signed); err != nil {
			return nil, err
		}
		build, err := interruptedBuild(body, resource, runBuild.Bool, signed, trust, enrollment)
		if err != nil {
			return nil, err
		}
		if build != nil {
			builds = append(builds, build)
		}
	}
	return builds, rows.Err()
}

func interruptedBuild(body []byte, resource string, runBuild bool, signed []byte, trust, enrollment uint64) (*workcodec.Receipt, error) {
	receipt := new(workcodec.Receipt)
	if err := workcodec.Decode(body, receipt); err != nil {
		return nil, err
	}
	if receipt.ReceiptPhase != workcodec.Accepted || receipt.TrustGeneration != trust || receipt.EnrollmentGeneration != enrollment {
		return nil, nil
	}
	if !runBuild {
		legacy, err := legacyBuildAcceptance(signed, receipt)
		if err != nil || !legacy {
			return nil, err
		}
	}
	receipt.ObservedGeneration = receipt.ResourceGeneration
	receipt.ResourceIds = []string{resource}
	return receipt, nil
}

// Version 3 kept only the first signed header for a resource generation. A
// builder credential delivery in that round can identify its reserved build step.
func legacyBuildAcceptance(signed []byte, receipt *workcodec.Receipt) (bool, error) {
	header := new(workcodec.SignedEnvelope)
	if err := workcodec.Decode(signed, header); err != nil {
		return false, err
	}
	if header.OperationId != receipt.OperationId || header.ResourceGeneration != receipt.ResourceGeneration {
		return false, nil
	}
	if workcodec.IsRunBuild(header) {
		return header.Step == receipt.Step && bytes.Equal(header.WorkDigest, receipt.WorkDigest), nil
	}
	step, attempt, _, valid := work.BuildStepPosition(work.StepNumber(header.Step))
	return header.Role == workcodec.BuilderRole && header.Action == workcodec.BuildDeliveryWork &&
		valid && attempt > 0 && step == work.StepNumber(receipt.Step), nil
}
