package recovery

import (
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
)

var errDestinationUnavailable = errors.New("checkpoint destination unavailable")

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
	end, err := endpoint.CheckpointEnd(ctx)
	if err != nil {
		return Trail{}, nil, errors.Join(ErrCheckpoint, errDestinationUnavailable, err)
	}
	if end < base.Sequence {
		if err := supplementCheckpointPrefix(ctx, endpoint, installation, end, base, readBackup); err != nil {
			return Trail{}, nil, err
		}
		end, err = endpoint.CheckpointEnd(ctx)
		if err != nil || end < base.Sequence {
			return Trail{}, nil, errors.Join(ErrCheckpoint, err)
		}
	}
	trail := Trail{Final: location, Head: base}
	if base.Sequence > 0 {
		entry, err := decodeDestinationEntry(ctx, endpoint, base.Sequence)
		if err != nil || !entry.MatchesHead(installation, base, key) {
			return Trail{}, nil, ErrCheckpoint
		}
	}
	if end == base.Sequence {
		return trail, endpoint, nil
	}
	last, err := decodeDestinationEntry(ctx, endpoint, end)
	if err != nil || last.Sequence != end {
		return Trail{}, nil, ErrCheckpoint
	}
	trail.Head = last.Head
	trail.Entries, err = ReadSuffix(ctx, endpoint, installation, base, last.Head, key)
	if err != nil {
		return Trail{}, nil, err
	}
	return trail, endpoint, nil
}

func decodeDestinationEntry(ctx context.Context, endpoint HandoverReplica, sequence uint64) (Checkpoint, error) {
	body, err := endpoint.GetCheckpoint(ctx, sequence)
	var entry Checkpoint
	if err != nil || len(body) > 4096 || json.Unmarshal(body, &entry) != nil {
		return Checkpoint{}, ErrCheckpoint
	}
	return entry, nil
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
	for _, intent := range intents {
		if intent.Sequence < floor {
			continue
		}
		if !trail.hasHandoverHead(base, intent) {
			return Trail{}, nil, 0, ErrCheckpoint
		}
		next, endpoint, err := readDestinationTrail(ctx, lookup, intent.Destination, installation, base, key, nil)
		if err != nil {
			return Trail{}, nil, 0, errors.Join(ErrCheckpoint, err)
		}
		index := intent.Sequence - base.Sequence
		if index >= uint64(len(next.Entries)) {
			continue
		}
		event := next.Entries[index]
		subject, _ := (SubjectKey{Kind: SubjectDestination, ID: installation, Destination: intent.Destination}).Ref()
		if event.Kind == DestinationMoved && event.Subject == subject && event.Previous == intent.HeadDigest {
			shared := min(len(trail.Entries), len(next.Entries))
			if shared > 0 && trail.Entries[shared-1].Digest != next.Entries[shared-1].Digest {
				return Trail{}, nil, 0, ErrCheckpoint
			}
			return next, endpoint, event.Sequence, nil
		}
	}
	return Trail{}, nil, 0, nil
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
	slices.SortFunc(intents, func(a, b Handover) int {
		switch {
		case a.Sequence > b.Sequence:
			return -1
		case a.Sequence < b.Sequence:
			return 1
		default:
			return 0
		}
	})
	return intents, nil
}
