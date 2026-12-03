//go:build linux

// Package upgrade orchestrates the installation-local CP binary transition.
package upgrade

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	Started    = "example.codename.upgrade.started"
	Succeeded  = "example.codename.upgrade.succeeded"
	RolledBack = "example.codename.upgrade.rolled_back"
	Failed     = "example.codename.upgrade.failed"

	// PublicationDelay runs from the later of the signed publication time and
	// this installation's first verified sight of the release. It is
	// independent of prepublication candidate observation.
	PublicationDelay = 48 * time.Hour
)

// Journal stages name the last step that an open attempt may have started.
const (
	stageBegin    = "begin"
	stageBackup   = "backup"
	stageExpand   = "expand"
	stageActivate = "activate"
	stageRollback = "rollback"
)

var (
	ErrLocked        = errors.New("upgrade-failed: local recovery is required")
	ErrCompatibility = errors.New("upgrade rollback is outside the signed compatibility window")
	ErrClock         = errors.New("system clock is behind the last release observation")
	ErrInterrupted   = errors.New("closed an upgrade attempt that an earlier run left open; run the command again")
	ErrRepository    = errors.New("the interrupted upgrade attempt needs the release repository to restore a verified binary")
	ErrInProgress    = errors.New("an earlier run's upgrade fence transaction is still in progress; run the command again later")
	// ErrForgotten reports a fence transaction whose commit status PostgreSQL
	// no longer keeps. The attempt is closed without committing it again.
	ErrForgotten = errors.New("PostgreSQL no longer knows whether the interrupted attempt's fence transaction committed")
	// ErrFenceMismatch reports an open attempt whose terminal event the
	// database refuses because the write hold is no longer the one that the
	// attempt's start committed: it was changed outside the upgrade tool. The
	// run changes nothing and keeps the attempt open (D-058, FV-R6D-001).
	ErrFenceMismatch = errors.New("the installation write hold no longer matches the open upgrade attempt")
)

// TransactionStatus is pg_xact_status of a fence transaction (D-058, R6DRO-001).
type TransactionStatus string

const (
	TransactionCommitted  TransactionStatus = "committed"
	TransactionAborted    TransactionStatus = "aborted"
	TransactionInProgress TransactionStatus = "in progress"
	// TransactionForgotten is the NULL status of a transaction too old to look up.
	TransactionForgotten TransactionStatus = ""
)

type ReleaseView interface {
	Latest() update.Release
	Digest(string) ([sha256.Size]byte, error)
	Download(context.Context, string, *update.Pin) ([]byte, error)
}

type Host interface {
	Step(context.Context, string, string) error
	// Stage keeps the verified candidate binary for Expand.
	Stage([]byte) error
	// Expand runs the staged candidate's migration executor for the target.
	Expand(context.Context, Target) error
	ActiveDigest() ([sha256.Size]byte, error)
	Activate([]byte) error
	Load() (Journal, error)
	Save(Journal) error
}

type Audit struct {
	ID                     work.ID
	Action, Version, Stage string
}

// Fence commits the start and the terminal event of an attempt. Begin and
// Finish hand their transaction's ID to record before COMMIT and roll back
// when record fails, so that the next run can ask Transaction whether they
// committed.
type Fence interface {
	Locked(context.Context) (bool, error)
	Begin(ctx context.Context, a Audit, resume bool, record func(uint64) error) error
	Finish(ctx context.Context, a Audit, lock bool, record func(uint64) error) error
	Reject(context.Context, Audit) error
	Transaction(context.Context, uint64) (TransactionStatus, error)
}

// Target names one signed release binary.
type Target struct {
	Version string            `json:"version,omitempty"`
	Digest  [sha256.Size]byte `json:"sha256"`
}

// Sighting records when --auto first and last verified the signed latest release.
type Sighting struct {
	Target
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Attempt is written ahead of every fence change and host step, so that the
// next run can close it after a crash.
type Attempt struct {
	ID              work.ID   `json:"id"`
	Target          Target    `json:"target"`
	From            Target    `json:"from"`
	CompatibleUntil time.Time `json:"compatibleUntil"`
	Revert          bool      `json:"revert,omitempty"`
	Resume          bool      `json:"resume,omitempty"`
	Stage           string    `json:"stage"`
	Outcome         Outcome   `json:"outcome,omitzero"`
	// BeginXact and FinishXact are the fence transactions, recorded before
	// they commit.
	BeginXact  uint64 `json:"beginXact,omitempty"`
	FinishXact uint64 `json:"finishXact,omitempty"`
}

// Outcome is the terminal event of an attempt. It is saved before the fence
// commits it.
type Outcome struct {
	Action string `json:"action"`
	Stage  string `json:"stage"`
	Lock   bool   `json:"lock"`
}

type Journal struct {
	Current         string    `json:"current"`
	Prior           Target    `json:"prior,omitzero"`
	CompatibleUntil time.Time `json:"compatibleUntil,omitzero"`
	Seen            Sighting  `json:"seen,omitzero"`
	// Held is a release that --auto skips because it was rolled back or reverted.
	Held Target `json:"held,omitzero"`
	// Rejected is the last audited refusal; an identical repeat is not audited again.
	Rejected string  `json:"rejected,omitempty"`
	Attempt  Attempt `json:"attempt,omitzero"`
}

type Coordinator struct {
	Host        Host
	Fence       Fence
	Now         func() time.Time
	AutoEnabled bool
}

func (c Coordinator) Apply(ctx context.Context, view ReleaseView, automatic bool) error {
	if automatic && !c.AutoEnabled {
		return nil
	}
	j, locked, err := c.recover(ctx, view)
	if automatic && errors.Is(err, ErrInProgress) {
		// The timer skips the round; a manual run reports it.
		return nil
	}
	if err != nil {
		return err
	}
	if locked {
		return ErrLocked
	}
	if automatic {
		if err := c.observe(&j); err != nil {
			return err
		}
	}
	return c.install(ctx, view, j, automatic)
}

// install moves the installation to the signed latest release when it is newer.
func (c Coordinator) install(ctx context.Context, view ReleaseView, j Journal, automatic bool) error {
	latest := view.Latest()
	active, err := c.Host.ActiveDigest()
	if err != nil {
		return err
	}
	switch update.CompareVersion(latest.Version, j.Current) {
	case -1:
		return update.ErrPolicy
	case 0:
		current, err := view.Digest(j.Current)
		if err != nil || current != active {
			return errors.Join(update.ErrPolicy, err)
		}
		return c.quiet(j)
	}
	if err := latest.Recall(); err != nil {
		return c.reject(ctx, j, latest.Version, "verification", err)
	}
	digest, err := view.Digest(latest.Version)
	if err != nil {
		return c.reject(ctx, j, latest.Version, "verification", err)
	}
	target := Target{Version: latest.Version, Digest: digest}
	if automatic {
		if due, err := c.due(ctx, view, &j, latest, target); err != nil || !due {
			return err
		}
	}
	candidate, err := view.Download(ctx, latest.Version, nil)
	if err != nil {
		return c.reject(ctx, j, latest.Version, "verification", err)
	}
	if err := c.Host.Step(ctx, "preflight", latest.Version); err != nil {
		return c.reject(ctx, j, latest.Version, "preflight", fmt.Errorf("preflight: %w", err))
	}
	if err := c.Host.Stage(candidate); err != nil {
		return c.reject(ctx, j, latest.Version, "preflight", fmt.Errorf("stage the candidate: %w", err))
	}
	attempt := Attempt{Target: target, From: Target{Version: j.Current, Digest: active}, CompatibleUntil: latest.CompatibleUntil}
	if err := c.begin(ctx, &j, attempt, stageBackup); err != nil {
		return err
	}
	return c.transition(ctx, view, j, candidate)
}

// observe stops --auto when the clock runs behind its last observation,
// which would otherwise shorten the publication delay.
func (c Coordinator) observe(j *Journal) error {
	now := c.Now()
	if now.Before(j.Seen.Last) {
		return ErrClock
	}
	j.Seen.Last = now
	return c.Host.Save(*j)
}

// due records the first verified sight of the signed latest release and
// reports whether --auto may install it now.
func (c Coordinator) due(ctx context.Context, view ReleaseView, j *Journal, latest update.Release, target Target) (bool, error) {
	now := j.Seen.Last
	if j.Seen.Target != target {
		if _, err := view.Download(ctx, target.Version, nil); err != nil {
			return false, c.reject(ctx, *j, target.Version, "verification", err)
		}
		j.Seen = Sighting{Target: target, First: now, Last: now}
	}
	start := j.Seen.First
	if latest.PublishedAt.After(start) {
		start = latest.PublishedAt
	}
	if j.Held != target && !now.Before(start.Add(PublicationDelay)) {
		return true, nil
	}
	j.Rejected = ""
	return false, c.Host.Save(*j)
}

func (c Coordinator) transition(ctx context.Context, view ReleaseView, j Journal, candidate []byte) error {
	version := j.Attempt.Target.Version
	if err := c.advance(&j, stageBackup); err != nil {
		return err
	}
	if err := c.Host.Step(ctx, "backup", version); err != nil {
		return c.close(ctx, j, Failed, "backup", false, err)
	}
	if _, err := view.Digest(version); err != nil {
		return c.close(ctx, j, Failed, "verification", false, err)
	}
	if err := c.advance(&j, stageExpand); err != nil {
		return err
	}
	if err := c.Host.Expand(ctx, j.Attempt.Target); err != nil {
		switch {
		case errors.Is(err, ErrCandidate):
			return c.close(ctx, j, Failed, "verification", false, err)
		case errors.Is(err, ports.ErrMigrationBusy):
			return c.close(ctx, j, Failed, "expand", false, err)
		}
		return c.close(ctx, j, Failed, "expand", true, err)
	}
	if _, err := view.Digest(version); err != nil {
		return c.close(ctx, j, Failed, "verification", true, err)
	}
	if err := c.advance(&j, stageActivate); err != nil {
		return err
	}
	if step, err := c.switchBinary(ctx, candidate, version); err != nil {
		return c.rollback(ctx, view, j, step, err)
	}
	return c.close(ctx, j, Succeeded, "health", false, nil)
}

func (c Coordinator) switchBinary(ctx context.Context, binary []byte, version string) (string, error) {
	if err := c.Host.Activate(binary); err != nil {
		return "activate", err
	}
	return "health", c.Host.Step(ctx, "health", version)
}

func (c Coordinator) rollback(ctx context.Context, view ReleaseView, j Journal, step string, cause error) error {
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	if err := c.advance(&j, stageRollback); err != nil {
		return errors.Join(cause, err)
	}
	if err := c.restore(recovery, view, j.Attempt.From, j.Attempt.CompatibleUntil); err != nil {
		return c.close(recovery, j, Failed, step, true, errors.Join(cause, err))
	}
	return c.close(recovery, j, RolledBack, step, false, cause)
}

// restore reinstalls a verified earlier binary inside its compatibility window.
func (c Coordinator) restore(ctx context.Context, view ReleaseView, target Target, until time.Time) error {
	binary, err := c.fetch(ctx, view, target, until)
	if err == nil {
		_, err = c.switchBinary(ctx, binary, target.Version)
	}
	return err
}

func (c Coordinator) fetch(ctx context.Context, view ReleaseView, target Target, until time.Time) ([]byte, error) {
	if target.Version == "" || !c.Now().Before(until) {
		return nil, ErrCompatibility
	}
	digest, err := view.Digest(target.Version)
	if err != nil || digest != target.Digest {
		return nil, errors.Join(update.ErrPolicy, err)
	}
	binary, err := view.Download(ctx, target.Version, nil)
	if err != nil {
		return nil, err
	}
	if !c.Now().Before(until) {
		return nil, ErrCompatibility
	}
	if _, err := view.Digest(target.Version); err != nil {
		return nil, err
	}
	return binary, nil
}

func (c Coordinator) Revert(ctx context.Context, view ReleaseView) error {
	j, locked, err := c.recover(ctx, view)
	if err != nil {
		return err
	}
	binary, err := c.fetch(ctx, view, j.Prior, j.CompatibleUntil)
	if err != nil {
		return c.reject(ctx, j, j.Prior.Version, "revert-verification", err)
	}
	active, err := c.Host.ActiveDigest()
	if err != nil {
		return err
	}
	attempt := Attempt{Target: j.Prior, From: Target{Version: j.Current, Digest: active}, CompatibleUntil: j.CompatibleUntil, Revert: true, Resume: locked}
	if err := c.begin(ctx, &j, attempt, "revert"); err != nil {
		return err
	}
	if err := c.advance(&j, stageActivate); err != nil {
		return err
	}
	if _, err := c.switchBinary(ctx, binary, j.Prior.Version); err != nil {
		return c.close(ctx, j, Failed, "revert", true, err)
	}
	return c.close(ctx, j, RolledBack, "revert", false, nil)
}

// begin writes the attempt ahead of the fence and its transaction before
// COMMIT. A refused compare-and-set committed nothing, so the attempt is
// dropped. Any other Begin failure leaves the attempt for the next run, which
// asks PostgreSQL whether the start committed.
func (c Coordinator) begin(ctx context.Context, j *Journal, attempt Attempt, stage string) error {
	var err error
	if attempt.ID, err = (id.Random{}).New(); err != nil {
		return err
	}
	attempt.Stage = stageBegin
	j.Attempt, j.Rejected = attempt, ""
	if err := c.Host.Save(*j); err != nil {
		return err
	}
	err = c.Fence.Begin(ctx, Audit{ID: attempt.ID, Action: Started, Version: attempt.Target.Version, Stage: stage}, attempt.Resume,
		func(xact uint64) error {
			j.Attempt.BeginXact = xact
			return c.Host.Save(*j)
		})
	if errors.Is(err, ports.ErrUpgradeFence) {
		j.Attempt = Attempt{}
		return errors.Join(err, c.Host.Save(*j))
	}
	return err
}

func (c Coordinator) advance(j *Journal, stage string) error {
	j.Attempt.Stage = stage
	return c.Host.Save(*j)
}

// close saves the outcome before the fence commits it, so that the next run
// can finish a crash between the two.
func (c Coordinator) close(ctx context.Context, j Journal, action, stage string, lock bool, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	j.Attempt.Outcome = Outcome{Action: action, Stage: stage, Lock: lock}
	if err := c.Host.Save(j); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, c.commit(ctx, j, TransactionAborted))
}

// commit finishes the attempt in the fence unless its recorded terminal
// transaction committed or is forgotten, and then settles the journal.
func (c Coordinator) commit(ctx context.Context, j Journal, recorded TransactionStatus) error {
	a := j.Attempt
	var err error
	switch recorded {
	case TransactionCommitted:
	case TransactionForgotten:
		err = fmt.Errorf("%w: terminal event of attempt %s", ErrForgotten, a.ID)
	case TransactionAborted, TransactionInProgress:
		event := Audit{ID: a.ID, Action: a.Outcome.Action, Version: a.Target.Version, Stage: a.Outcome.Stage}
		if err := c.Fence.Finish(ctx, event, a.Outcome.Lock, func(xact uint64) error {
			j.Attempt.FinishXact = xact
			return c.Host.Save(j)
		}); err != nil {
			if errors.Is(err, ports.ErrUpgradeFence) {
				return c.mismatch(ctx, a, err)
			}
			return err
		}
	}
	return errors.Join(err, c.Host.Save(j.settle()))
}

// mismatch explains a terminal event that the fence refused. Finish expects
// the hold that the attempt's start committed, so a refusal means that the
// hold was changed outside the tool. The evidence disagrees, so the run
// neither audits the terminal event nor settles the journal, and it does not
// touch the hold; it names the supported ways out instead.
func (c Coordinator) mismatch(ctx context.Context, a Attempt, refused error) error {
	state := "writes are no longer held"
	held, err := c.Fence.Locked(ctx)
	switch {
	case err != nil:
		state = "the hold could not be read"
	case held:
		state = "the hold changed while the event was committed"
	}
	return errors.Join(fmt.Errorf("%w: attempt %s could not commit its %s event at %s (failed lock %t) because %s. "+
		"The attempt stays open and this run changed nothing. Set installations.upgrade_failed_locked back to true "+
		"as the attempt's start left it and run the command again; --revert then releases a remaining failed lock. "+
		"Otherwise recover the installation with its DR procedure",
		ErrFenceMismatch, a.ID, a.Outcome.Action, a.Outcome.Stage, a.Outcome.Lock, state), refused, err)
}

// transaction asks PostgreSQL about a fence transaction recorded before its
// COMMIT; one without a record never committed. A transaction that is still
// open ends the run with ErrInProgress.
func (c Coordinator) transaction(ctx context.Context, xact uint64) (TransactionStatus, error) {
	if xact == 0 {
		return TransactionAborted, nil
	}
	status, err := c.Fence.Transaction(ctx, xact)
	if err == nil && status == TransactionInProgress {
		err = fmt.Errorf("%w (transaction %d)", ErrInProgress, xact)
	}
	return status, err
}

// settle applies a closed attempt to the installed state.
func (j Journal) settle() Journal {
	a := j.Attempt
	j.Attempt = Attempt{}
	switch {
	case a.Outcome.Action == Succeeded:
		j.Current, j.Prior, j.CompatibleUntil, j.Held = a.Target.Version, a.From, a.CompatibleUntil, Target{}
	case a.Revert && a.Outcome.Action == RolledBack:
		if a.From.Version != a.Target.Version {
			j.Held = a.From
		}
		j.Current, j.Prior, j.CompatibleUntil = a.Target.Version, Target{}, time.Time{}
	case a.Revert:
		// A failed revert keeps the journal so that the operator can retry it.
	case a.Outcome.Lock:
		j.Prior, j.CompatibleUntil, j.Held = a.From, a.CompatibleUntil, a.Target
	case a.Outcome.Action == RolledBack:
		j.Held = a.Target
	}
	return j
}

// recover loads the journal and closes an attempt that an earlier run left
// open, asking PostgreSQL whether its recorded fence transaction committed.
// A run that closes one stops there instead of starting a transition.
// Without a view it closes only attempts that need no earlier binary.
func (c Coordinator) recover(ctx context.Context, view ReleaseView) (Journal, bool, error) {
	j, err := c.Host.Load()
	if err != nil {
		return Journal{}, false, err
	}
	a := &j.Attempt
	starting := a.Outcome.Action == "" && a.Stage == stageBegin
	recorded := a.FinishXact
	if starting {
		recorded = a.BeginXact
	}
	// An open fence transaction holds the installation lock that Locked takes.
	status, err := c.transaction(ctx, recorded)
	if err != nil {
		return j, false, err
	}
	locked, err := c.Fence.Locked(ctx)
	if err != nil || a.ID == (work.ID{}) {
		return j, locked, err
	}
	if starting && status != TransactionCommitted {
		err = c.drop(&j, status)
		return j, locked, err
	}
	var cause error
	if a.Outcome.Action == "" {
		switch a.Stage {
		case stageBegin:
			a.Outcome = Outcome{Action: Failed, Stage: a.Stage, Lock: a.Resume}
		case stageBackup:
			a.Outcome = Outcome{Action: Failed, Stage: a.Stage, Lock: a.Resume}
		case stageExpand:
			a.Outcome = Outcome{Action: Failed, Stage: a.Stage, Lock: true}
		default:
			if view == nil {
				return j, locked, ErrRepository
			}
			a.Outcome, cause = c.recoverBinary(ctx, view, *a)
		}
		if err := c.Host.Save(j); err != nil {
			return j, locked, errors.Join(cause, err)
		}
		status = TransactionAborted
	}
	if err := c.commit(ctx, j, status); err != nil {
		return j, locked, errors.Join(cause, err)
	}
	closed := fmt.Errorf("%w: attempt %s %s at %s", ErrInterrupted, a.ID, a.Outcome.Action, a.Outcome.Stage)
	if a.Outcome.Lock {
		closed = errors.Join(closed, ErrLocked)
	}
	return j, a.Outcome.Lock, errors.Join(closed, cause)
}

// drop forgets an attempt whose start did not commit, since a terminal event
// would have no start.
func (c Coordinator) drop(j *Journal, status TransactionStatus) error {
	var forgotten error
	if status == TransactionForgotten {
		forgotten = fmt.Errorf("%w: start of attempt %s", ErrForgotten, j.Attempt.ID)
	}
	j.Attempt = Attempt{}
	return errors.Join(ErrInterrupted, forgotten, c.Host.Save(*j))
}

// recoverBinary finishes a crash after the binary may have changed: an
// upgrade returns to its source release and a revert retries its target.
func (c Coordinator) recoverBinary(ctx context.Context, view ReleaseView, a Attempt) (Outcome, error) {
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	target, stage := a.From, a.Stage
	if a.Revert {
		target, stage = a.Target, "revert"
	}
	if err := c.restore(recovery, view, target, a.CompatibleUntil); err != nil {
		return Outcome{Action: Failed, Stage: stage, Lock: true}, err
	}
	return Outcome{Action: RolledBack, Stage: stage}, nil
}

// Reject audits a refusal that happened before the release could be opened.
// An interrupted attempt is closed first when it needs no release, so an
// unreachable repository does not keep the write hold.
func (c Coordinator) Reject(ctx context.Context, version, stage string, cause error) error {
	j, _, err := c.recover(ctx, nil)
	if err != nil {
		return errors.Join(cause, err)
	}
	return c.reject(ctx, j, version, stage, cause)
}

// reject audits a refusal before any transition starts. A transport failure
// is not a release decision, and an identical repeat is folded into the last one.
func (c Coordinator) reject(ctx context.Context, j Journal, version, stage string, cause error) error {
	key := version + "@" + stage
	if update.Unavailable(cause) || j.Rejected == key {
		return cause
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	attempt, err := (id.Random{}).New()
	if err == nil {
		err = c.Fence.Reject(ctx, Audit{ID: attempt, Action: Failed, Version: version, Stage: stage})
	}
	if err == nil {
		j.Rejected = key
		err = c.Host.Save(j)
	}
	return errors.Join(cause, err)
}

// quiet ends a run that changed nothing, so that a later refusal is audited again.
func (c Coordinator) quiet(j Journal) error {
	if j.Rejected == "" {
		return nil
	}
	j.Rejected = ""
	return c.Host.Save(j)
}
