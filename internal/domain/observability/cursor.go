package observability

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	cursorVersion       = "v1_"
	cursorPositionBytes = 8
	cursorPayloadMax    = cursorPositionBytes + 3*binary.MaxVarintLen64
)

type cursorState struct {
	position uint64
	anchor   time.Time
	expires  time.Time
}

func newCursorCipher(key [32]byte) (cipher.AEAD, error) {
	if key == ([32]byte{}) {
		return nil, ErrInvalidRequest
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func cursorBinding(r Request) ([]byte, error) {
	return json.Marshal(struct {
		AccessID    work.ID
		SubjectID   model.SubjectID
		SubjectKind model.SubjectKind
		Target      Target
		IncludeLogs bool
		Follow      bool
		From        time.Time
		Until       time.Time
	}{r.AccessID, r.Tenant.Subject().ID(), r.Tenant.Subject().Kind(), r.Target,
		r.IncludeLogs, r.Follow, r.From.UTC(), r.Until.UTC()})
}

func encodeCursor(box cipher.AEAD, binding []byte, state cursorState) string {
	data := binary.BigEndian.AppendUint64(nil, state.position)
	data = binary.AppendVarint(data, state.anchor.Unix())
	data = binary.AppendVarint(data, int64(state.anchor.Nanosecond()))
	data = binary.AppendVarint(data, state.expires.Unix())
	nonce := make([]byte, box.NonceSize())
	rand.Read(nonce)
	return cursorVersion + base64.RawURLEncoding.EncodeToString(box.Seal(nonce, nonce, data, binding))
}

func decodeCursor(box cipher.AEAD, binding []byte, token string) (cursorState, error) {
	payload, ok := strings.CutPrefix(token, cursorVersion)
	nonceSize := box.NonceSize()
	overhead := box.Overhead() + nonceSize
	if !ok || len(payload) > base64.RawURLEncoding.EncodedLen(overhead+cursorPayloadMax) ||
		strings.ContainsAny(payload, "\r\n") {
		return cursorState{}, ErrInvalidCursor
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || len(sealed) < overhead+cursorPositionBytes+3 {
		return cursorState{}, ErrInvalidCursor
	}
	data, err := box.Open(nil, sealed[:nonceSize], sealed[nonceSize:], binding)
	if err != nil {
		return cursorState{}, ErrInvalidCursor
	}
	return parseCursor(data)
}

func parseCursor(data []byte) (cursorState, error) {
	seconds, n := binary.Varint(data[cursorPositionBytes:])
	if n <= 0 {
		return cursorState{}, ErrInvalidCursor
	}
	nanos, m := binary.Varint(data[cursorPositionBytes+n:])
	if m <= 0 || nanos < 0 || nanos >= int64(time.Second) {
		return cursorState{}, ErrInvalidCursor
	}
	rest := data[cursorPositionBytes+n+m:]
	expires, k := binary.Varint(rest)
	if k <= 0 || k != len(rest) {
		return cursorState{}, ErrInvalidCursor
	}
	return cursorState{
		position: binary.BigEndian.Uint64(data[:cursorPositionBytes]),
		anchor:   time.Unix(seconds, nanos).UTC(),
		expires:  time.Unix(expires, 0).UTC(),
	}, nil
}
