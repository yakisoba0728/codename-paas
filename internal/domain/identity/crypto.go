package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"golang.org/x/crypto/argon2"
)

const (
	argon2PHC      = "$argon2id$v=19$m=65536,t=3,p=1$"
	passwordMemory = 64 * 1024
	passwordRounds = 3
	passwordIdle   = time.Second
	totpKeySize    = 20
	totpPeriod     = 30
	secretSize     = 32
)

// The next derivation faults returned memory back in, so passwordIdle outlasts the gaps within a burst
// of derivations and still leaves a margin before QR-11 samples, two seconds after the last request.
var passwordArea = &workArea{idle: passwordIdle, release: debug.FreeOSMemory}

// workArea runs Argon2id derivations. The Go runtime keeps their passwordMemory work areas resident,
// so release runs once idle has passed since the last derivation finished with none started since.
// It runs under mu, so a derivation that arrives meanwhile waits for it instead of overlapping it.
type workArea struct {
	idle    time.Duration
	release func()

	mu     sync.Mutex
	active int
	epoch  uint64
	timer  *time.Timer
}

func (w *workArea) derive(password, salt []byte) []byte {
	w.begin()
	defer w.finish()
	return argon2.IDKey(password, salt, passwordRounds, passwordMemory, 1, 32)
}

func (w *workArea) begin() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.active++
	w.epoch++
}

func (w *workArea) finish() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active--; w.active > 0 {
		return
	}
	if w.timer != nil {
		w.timer.Stop()
	}
	epoch := w.epoch
	w.timer = time.AfterFunc(w.idle, func() { w.expire(epoch) })
}

// expire ignores a timer that fires late for an idle period a later derivation already ended.
func (w *workArea) expire(epoch uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active == 0 && w.epoch == epoch {
		w.release()
	}
}

func passwordHash(password secretvalue.Value) (string, error) {
	var salt [16]byte
	rand.Read(salt[:])
	var phc string
	err := password.Reveal(func(data []byte) error {
		if len(data) < 12 || len(data) > 1024 {
			return errcode.REQ006
		}
		key := passwordArea.derive(data, salt[:])
		defer clear(key)
		phc = argon2PHC + base64.RawStdEncoding.EncodeToString(salt[:]) + "$" + base64.RawStdEncoding.EncodeToString(key)
		return nil
	})
	if err != nil {
		return "", errcode.REQ006
	}
	return phc, nil
}

func verifyPassword(password secretvalue.Value, phc string) bool {
	params, ok := strings.CutPrefix(phc, argon2PHC)
	if !ok || len(params) != 66 {
		return false
	}
	saltText, keyText, ok := strings.Cut(params, "$")
	if !ok {
		return false
	}
	salt, saltErr := base64.RawStdEncoding.Strict().DecodeString(saltText)
	expected, keyErr := base64.RawStdEncoding.Strict().DecodeString(keyText)
	if saltErr != nil || keyErr != nil || len(salt) != 16 || len(expected) != 32 {
		return false
	}
	defer clear(expected)
	return password.Reveal(func(data []byte) error {
		if len(data) < 12 || len(data) > 1024 {
			return errcode.AUTH001
		}
		actual := passwordArea.derive(data, salt)
		defer clear(actual)
		if subtle.ConstantTimeCompare(actual, expected) != 1 {
			return errcode.AUTH001
		}
		return nil
	}) == nil
}

func (s *Service) mac(purpose string, parts ...[]byte) work.Digest {
	return digest(s.macKey[:], "codename/identity/v1/"+purpose, parts...)
}

func digest(key []byte, purpose string, parts ...[]byte) work.Digest {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(purpose))
	for _, part := range parts {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write(part)
	}
	var result work.Digest
	mac.Sum(result[:0])
	return result
}

func newSealer(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Service) credential(prefix string, binding ...[]byte) (secretvalue.Value, work.Digest) {
	var raw [secretSize]byte
	rand.Read(raw[:])
	defer clear(raw[:])
	encoded := append([]byte(prefix), make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))...)
	defer clear(encoded)
	base64.RawURLEncoding.Encode(encoded[len(prefix):], raw[:])
	return secretvalue.New(encoded), s.mac(prefix, append(binding, raw[:])...)
}

func (s *Service) credentialMAC(prefix string, value secretvalue.Value, binding ...[]byte) (work.Digest, error) {
	var mac work.Digest
	err := value.Reveal(func(data []byte) error {
		encoded, ok := bytes.CutPrefix(data, []byte(prefix))
		var raw [secretSize]byte
		defer clear(raw[:])
		if !ok || len(encoded) != base64.RawURLEncoding.EncodedLen(len(raw)) {
			return errcode.AUTH001
		}
		size, err := base64.RawURLEncoding.Strict().Decode(raw[:], encoded)
		if err != nil || size != len(raw) {
			return errcode.AUTH001
		}
		mac = s.mac(prefix, append(binding, raw[:])...)
		return nil
	})
	if err != nil {
		return work.Digest{}, errcode.AUTH001
	}
	return mac, nil
}

func (s *Service) userAAD(user User) []byte {
	return append(append([]byte(nil), s.installation[:]...), user.ID[:]...)
}

func (s *Service) totpStep(user User, evidence secretvalue.Value, now time.Time) (uint64, error) {
	nonceSize := s.sealer.NonceSize()
	if len(user.TOTPCiphertext) != nonceSize+s.sealer.Overhead()+totpKeySize {
		return 0, errcode.PLATFORM001
	}
	nonce, ciphertext := user.TOTPCiphertext[:nonceSize], user.TOTPCiphertext[nonceSize:]
	key, err := s.sealer.Open(nil, nonce, ciphertext, s.userAAD(user))
	if err != nil || len(key) != totpKeySize {
		clear(key)
		return 0, errcode.PLATFORM001
	}
	defer clear(key)

	var matched uint64
	err = evidence.Reveal(func(code []byte) error {
		period := now.Unix() / totpPeriod
		if len(code) != 6 || period <= 0 {
			return errcode.AUTH003
		}
		current := uint64(period)
		for _, step := range [3]uint64{current - 1, current, current + 1} {
			if subtle.ConstantTimeCompare(code, totp(key, step)) == 1 {
				matched = step
			}
		}
		if matched <= user.LastTOTPStep {
			return errcode.AUTH003
		}
		return nil
	})
	if err != nil {
		return 0, errcode.AUTH003
	}
	return matched, nil
}

func totp(key []byte, step uint64) []byte {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], step)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	value := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Appendf(nil, "%06d", value%1_000_000)
}
