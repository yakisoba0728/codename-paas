package recovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var (
	errDestinationUnavailable = errors.New("checkpoint destination unavailable")
	errDestinationEmpty       = errors.New("checkpoint destination empty")
)

const handoverPurpose = "codename/recovery-checkpoint-handover/1\x00"

// DestinationID identifies a configured bucket by its canonical endpoint and name.
func DestinationID(canonicalEndpoint, bucket string) work.Digest {
	return sha256.Sum256([]byte(canonicalEndpoint + "\n" + bucket))
}

type Handover struct {
	Installation         work.ID     `json:"installation"`
	Attempt              work.ID     `json:"attempt"`
	Source               work.Digest `json:"source"`
	Destination          work.Digest `json:"destination"`
	CredentialGeneration uint64      `json:"credential_generation"`
	Sequence             uint64      `json:"sequence"`
	HeadDigest           work.Digest `json:"head_digest"`
	Signature            []byte      `json:"signature"`
}

func (h Handover) Name() string {
	return strconv.FormatUint(h.Sequence, 10) + "-" + h.Attempt.String()
}

func (h Handover) valid() bool {
	return h.Installation != (work.ID{}) && h.Attempt != (work.ID{}) &&
		h.Source != (work.Digest{}) && h.Destination != (work.Digest{}) && h.Source != h.Destination &&
		h.CredentialGeneration > 0 && h.CredentialGeneration <= math.MaxInt64 && h.Sequence < math.MaxInt64 &&
		(h.Sequence == 0) == (h.HeadDigest == (work.Digest{}))
}

func (h Handover) signingInput() []byte {
	body := append([]byte{}, h.Installation[:]...)
	body = append(body, h.Attempt[:]...)
	body = append(body, h.Source[:]...)
	body = append(body, h.Destination[:]...)
	body = binary.BigEndian.AppendUint64(body, h.CredentialGeneration)
	body = binary.BigEndian.AppendUint64(body, h.Sequence)
	body = append(body, h.HeadDigest[:]...)
	digest := sha256.Sum256(body)
	return append([]byte(handoverPurpose), digest[:]...)
}

func SignHandover(intent Handover, sign func([]byte) ([]byte, error)) (Handover, error) {
	if !intent.valid() || sign == nil {
		return Handover{}, ErrCheckpoint
	}
	signature, err := sign(intent.signingInput())
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Handover{}, ErrCheckpoint
	}
	intent.Signature = signature
	return intent, nil
}

func (h Handover) Verify(installation work.ID, source work.Digest, key ed25519.PublicKey) bool {
	return len(key) == ed25519.PublicKeySize && h.valid() && h.Installation == installation && h.Source == source &&
		ed25519.Verify(key, h.signingInput(), h.Signature)
}

type HandoverReplica interface {
	CheckpointEndpoint
	ListHandovers(context.Context) (map[string][]byte, error)
}

type HandoverLookup func(work.Digest) (HandoverReplica, error)

type Trail struct {
	Final   work.Digest
	Head    Head
	Entries []Checkpoint
}

// FollowHandovers accepts only moves proved by matching events in the destination's
// signed chain. Only the destination named in the backup may be repaired.
func FollowHandovers(ctx context.Context, lookup HandoverLookup, location, fallback work.Digest, installation work.ID,
	base Head, key ed25519.PublicKey, readBackup CheckpointPage,
) (Trail, error) {
	if lookup == nil || !base.valid() || len(key) != ed25519.PublicKeySize || location == (work.Digest{}) {
		return Trail{}, ErrCheckpoint
	}
	trail, current, err := readDestinationTrail(ctx, lookup, location, installation, base, key, readBackup)
	floor := base.Sequence
	if err != nil {
		if fallback == (work.Digest{}) || fallback == location || !errors.Is(err, errDestinationUnavailable) {
			return Trail{}, err
		}
		trail, current, err = readDestinationTrail(ctx, lookup, fallback, installation, base, key, nil)
		if err != nil {
			return Trail{}, err
		}
		floor = lastArrival(trail, installation)
		if floor == 0 {
			return Trail{}, ErrCheckpoint
		}
	}
	for {
		// Returning to a location proves that earlier departures are historical.
		floor = max(floor, lastArrival(trail, installation))
		next, endpoint, order, err := nextHandover(ctx, lookup, current, trail, installation, base, key, floor)
		if err != nil {
			return Trail{}, err
		}
		if order == 0 {
			return trail, nil
		}
		trail, current, floor = next, endpoint, order
	}
}

// CheckRestoredDestination authenticates a backup prefix in a re-registered location.
func CheckRestoredDestination(ctx context.Context, endpoint HandoverReplica, destination work.Digest, installation work.ID,
	base Head, key ed25519.PublicKey, requireArrival bool,
) error {
	trail, _, err := readDestinationTrail(ctx, func(work.Digest) (HandoverReplica, error) { return endpoint, nil },
		destination, installation, base, key, nil)
	if err != nil {
		return err
	}
	if requireArrival && lastArrival(trail, installation) == 0 {
		return ErrCheckpoint
	}
	return nil
}

func readDestinationTrail(ctx context.Context, lookup HandoverLookup, location work.Digest, installation work.ID,
	base Head, key ed25519.PublicKey, readBackup CheckpointPage,
) (Trail, HandoverReplica, error) {
	endpoint, err := lookup(location)
	if err != nil {
		return Trail{}, nil, errors.Join(ErrCheckpoint, errDestinationUnavailable, err)
	}
	end, err := destinationEnd(ctx, endpoint, installation, base, key, readBackup)
	if err != nil {
		return Trail{}, nil, err
	}
	trail := Trail{Final: location, Head: base}
	verifier, err := destinationVerifier(ctx, endpoint, installation, base, key, readBackup)
	if err != nil {
		return Trail{}, nil, err
	}
	if end == base.Sequence {
		return trail, endpoint, nil
	}
	last, err := decodeCheckpoint(ctx, endpoint, end)
	if err != nil {
		return Trail{}, nil, errors.Join(ErrCheckpoint, err)
	}
	trail.Head = last.Head
	trail.Entries, err = verifier.readSuffix(ctx, endpoint, last.Head)
	if err != nil && readBackup == nil && base.Sequence != 0 {
		// Older callers can supply just a recovery-signed anchor. A delegated suffix also needs its prefix.
		if full, fullErr := remoteCheckpointPrefix(ctx, endpoint, installation, base, key); fullErr == nil {
			trail.Entries, err = full.readSuffix(ctx, endpoint, last.Head)
		}
	}
	if err != nil {
		return Trail{}, nil, err
	}
	return trail, endpoint, nil
}

// destinationEnd reads the last checkpoint sequence at a handover destination.
// A destination behind base is first supplemented with the authenticated
// prefix, and the end is read again.
func destinationEnd(ctx context.Context, endpoint HandoverReplica, installation work.ID,
	base Head, key ed25519.PublicKey, readBackup CheckpointPage,
) (uint64, error) {
	end, err := endpoint.CheckpointEnd(ctx)
	if errors.Is(err, ports.ErrCheckpointListingIntegrity) {
		return 0, errors.Join(ErrCheckpoint, err)
	}
	if err != nil {
		return 0, errors.Join(ErrCheckpoint, errDestinationUnavailable, err)
	}
	if end < base.Sequence {
		if end == 0 && readBackup == nil {
			// Nothing to authenticate: an empty location shows neither the chain nor a branch of it.
			return 0, errors.Join(ErrCheckpoint, errDestinationEmpty)
		}
		if err := supplementCheckpointPrefix(ctx, endpoint, installation, end, base, key, readBackup); err != nil {
			return 0, err
		}
		end, err = endpoint.CheckpointEnd(ctx)
		if err != nil || end < base.Sequence {
			return 0, errors.Join(ErrCheckpoint, err)
		}
	}
	return end, nil
}

func destinationVerifier(ctx context.Context, endpoint HandoverReplica, installation work.ID,
	base Head, key ed25519.PublicKey, readBackup CheckpointPage,
) (CheckpointVerifier, error) {
	if base.Sequence == 0 {
		return NewCheckpointVerifier(installation, base, key)
	}
	entry, err := decodeCheckpoint(ctx, endpoint, base.Sequence)
	if err != nil {
		return CheckpointVerifier{}, errors.Join(ErrCheckpoint, err)
	}
	if readBackup != nil {
		verified, err := CheckpointPrefix(ctx, installation, base, key, readBackup)
		if err != nil {
			return verified, err
		}
		if entry.MatchesHead(installation, base, key) || entry.MatchesHead(installation, base, verified.OnlineKey()) {
			return verified, nil
		}
		return verified, ErrCheckpoint
	}
	if entry.Kind != CheckpointKeyDelegated && entry.MatchesHead(installation, base, key) {
		return NewCheckpointVerifier(installation, base, key)
	}
	return remoteCheckpointPrefix(ctx, endpoint, installation, base, key)
}

func remoteCheckpointPrefix(ctx context.Context, endpoint HandoverReplica, installation work.ID,
	base Head, key ed25519.PublicKey,
) (CheckpointVerifier, error) {
	verifier, err := NewCheckpointVerifier(installation, Head{}, key)
	if err != nil {
		return verifier, err
	}
	for verifier.Head().Sequence < base.Sequence {
		entry, err := decodeCheckpoint(ctx, endpoint, verifier.Head().Sequence+1)
		if err != nil {
			return verifier, err
		}
		if err := verifier.Accept(entry); err != nil {
			return verifier, err
		}
	}
	if verifier.Head() != base {
		return verifier, ErrCheckpoint
	}
	return verifier, nil
}

func lastArrival(trail Trail, installation work.ID) uint64 {
	subject, _ := (SubjectKey{Kind: SubjectDestination, ID: installation, Destination: trail.Final}).Ref()
	for _, entry := range slices.Backward(trail.Entries) {
		if entry.Kind == DestinationMoved && entry.Subject == subject {
			return entry.Sequence
		}
	}
	return 0
}

func nextHandover(ctx context.Context, lookup HandoverLookup, current HandoverReplica, trail Trail, installation work.ID,
	base Head, key ed25519.PublicKey, floor uint64,
) (Trail, HandoverReplica, uint64, error) {
	intents, err := readHandovers(ctx, current, installation, trail.Final, key)
	if err != nil {
		return Trail{}, nil, 0, err
	}
	for start := 0; start < len(intents) && intents[start].Sequence >= floor; {
		end := start + 1
		for end < len(intents) && intents[end].Sequence == intents[start].Sequence {
			end++
		}
		next, endpoint, order, err := judgeHandovers(ctx, lookup, trail, installation, base, key, intents[start:end])
		if err != nil || order != 0 {
			return next, endpoint, order, err
		}
		start = end
	}
	return Trail{}, nil, 0, nil
}

// judgeHandovers decides the attempts that left one source at the same head. The chain holds one entry
// after that head, so a destination that proves the move decides the sequence even when another
// attempt's destination is unreachable, gone or empty, since those show no history at all. Every
// destination that can be read must authenticate against the backup head and agree with the source and
// with every other readable copy wherever they overlap. Anything else is another branch of the signed
// chain, a second destination proving its own move included, and refuses the restore whatever the
// other attempts show (12 §8.3). Every attempt is read before deciding, so the result does not depend
// on the order the source lists them in.
func judgeHandovers(ctx context.Context, lookup HandoverLookup, trail Trail, installation work.ID,
	base Head, key ed25519.PublicKey, attempts []Handover,
) (Trail, HandoverReplica, uint64, error) {
	for _, intent := range attempts {
		if !trail.hasHandoverHead(base, intent) {
			return Trail{}, nil, 0, ErrCheckpoint
		}
	}
	var (
		next     Trail
		endpoint HandoverReplica
		order    uint64
		absent   error
	)
	copies := []Trail{trail}
	judged := make(map[work.Digest]bool, len(attempts))
	for _, intent := range attempts {
		if judged[intent.Destination] {
			continue
		}
		judged[intent.Destination] = true
		candidate, replica, err := readDestinationTrail(ctx, lookup, intent.Destination, installation, base, key, nil)
		if errors.Is(err, errDestinationUnavailable) || errors.Is(err, errDestinationEmpty) {
			absent = errors.Join(absent, err)
			continue
		}
		if err != nil {
			return Trail{}, nil, 0, errors.Join(ErrCheckpoint, err)
		}
		if slices.ContainsFunc(copies, candidate.diverges) {
			return Trail{}, nil, 0, ErrCheckpoint
		}
		copies = append(copies, candidate)
		// Two destinations proving their own moves diverge at T+1, so only one gets this far.
		if event, ok := candidate.provesHandover(base, installation, intent); ok {
			next, endpoint, order = candidate, replica, event.Sequence
		}
	}
	switch {
	case order != 0:
		return next, endpoint, order, nil
	case absent != nil:
		return Trail{}, nil, 0, errors.Join(ErrCheckpoint, absent)
	default:
		return Trail{}, nil, 0, nil
	}
}

// diverges reports whether two copies authenticated from one head disagree where both hold entries.
// Each entry's digest covers the one before it, so the last shared entry decides.
func (t Trail) diverges(other Trail) bool {
	shared := min(len(t.Entries), len(other.Entries))
	return shared > 0 && t.Entries[shared-1].Digest != other.Entries[shared-1].Digest
}

// provesHandover returns the move event that commits intent: the entry right after its head, naming
// its destination and chained to its head digest.
func (t Trail) provesHandover(base Head, installation work.ID, intent Handover) (Checkpoint, bool) {
	index := intent.Sequence - base.Sequence
	if index >= uint64(len(t.Entries)) {
		return Checkpoint{}, false
	}
	event := t.Entries[index]
	subject, _ := (SubjectKey{Kind: SubjectDestination, ID: installation, Destination: intent.Destination}).Ref()
	return event, event.Kind == DestinationMoved && event.Subject == subject && event.Previous == intent.HeadDigest
}

func (t Trail) hasHandoverHead(base Head, intent Handover) bool {
	if intent.Sequence == base.Sequence {
		return intent.HeadDigest == base.Digest
	}
	index := intent.Sequence - base.Sequence - 1
	return index < uint64(len(t.Entries)) && t.Entries[index].Digest == intent.HeadDigest
}

func readHandovers(ctx context.Context, remote HandoverReplica, installation work.ID, source work.Digest, key ed25519.PublicKey) ([]Handover, error) {
	objects, err := remote.ListHandovers(ctx)
	if err != nil {
		return nil, errors.Join(ErrCheckpoint, err)
	}
	intents := make([]Handover, 0, len(objects))
	for name, raw := range objects {
		var intent Handover
		if len(raw) > 4096 || json.Unmarshal(raw, &intent) != nil || intent.Name() != name || !intent.Verify(installation, source, key) {
			return nil, ErrCheckpoint
		}
		intents = append(intents, intent)
	}
	// Newest head first; attempts at one head in a fixed order, since the listing is a map.
	slices.SortFunc(intents, func(a, b Handover) int {
		return cmp.Or(cmp.Compare(b.Sequence, a.Sequence), bytes.Compare(a.Destination[:], b.Destination[:]),
			bytes.Compare(a.Attempt[:], b.Attempt[:]))
	})
	return intents, nil
}
