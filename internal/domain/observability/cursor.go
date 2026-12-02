package observability

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	cursorVersion      = "v1_"
	cursorPayloadBytes = 28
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
	return cipher.NewGCMWithRandomNonce(block)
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
	data = binary.BigEndian.AppendUint64(data, uint64(state.anchor.Unix()))
	data = binary.BigEndian.AppendUint32(data, uint32(state.anchor.Nanosecond()))
	return cursorVersion + base64.RawURLEncoding.EncodeToString(box.Seal(nil, nil, binary.BigEndian.AppendUint64(data, uint64(state.expires.Unix())), binding))
}

func decodeCursor(box cipher.AEAD, binding []byte, token string) (cursorState, error) {
	payload, ok := strings.CutPrefix(token, cursorVersion)
	if !ok || len(payload) != base64.RawURLEncoding.EncodedLen(box.Overhead()+cursorPayloadBytes) ||
		strings.ContainsAny(payload, "\r\n") {
		return cursorState{}, ErrInvalidCursor
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		return cursorState{}, ErrInvalidCursor
	}
	data, err := box.Open(nil, nil, sealed, binding)
	if err != nil {
		return cursorState{}, ErrInvalidCursor
	}
	return cursorState{
		position: binary.BigEndian.Uint64(data[:8]),
		anchor: time.Unix(int64(binary.BigEndian.Uint64(data[8:16])),
			int64(binary.BigEndian.Uint32(data[16:20]))).UTC(),
		expires: time.Unix(int64(binary.BigEndian.Uint64(data[20:])), 0).UTC(),
	}, nil
}
