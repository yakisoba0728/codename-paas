// Package identity manages installation-bound human and purpose credentials.
package identity

import (
	"context"
	"crypto/cipher"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	bootstrapPrefix = "cdn_st_"
	loginPrefix     = "cdn_login_"
	sessionPrefix   = "cdn_session_"
	stepUpPrefix    = "cdn_step_"
	recoveryPrefix  = "cdn_recovery_"

	bootstrapTTL = 10 * time.Minute
	challengeTTL = 5 * time.Minute
	stepUpTTL    = 90 * time.Second
	sessionTTL   = 12 * time.Hour
	idleTTL      = 30 * time.Minute
)

type Service struct {
	store        Store
	clock        interface{ Now() time.Time }
	ids          ports.IDSource
	installation work.ID
	macKey       work.Digest
	sealer       cipher.AEAD
	dummyPHC     string
	budget       attempts
	passwordWork chan struct{}
}

func New(store Store, clock interface{ Now() time.Time }, ids ports.IDSource, installation work.ID, key secretvalue.Value) (*Service, error) {
	if store == nil || clock == nil || ids == nil || installation == (work.ID{}) {
		return nil, errcode.REQ006
	}
	service := &Service{
		store: store, clock: clock, ids: ids, installation: installation, passwordWork: make(chan struct{}, 2),
	}
	err := key.Reveal(func(data []byte) error {
		if len(data) != secretSize || subtleZero(data) {
			return errcode.REQ006
		}
		service.macKey = digest(data, "codename/identity/mac/v1", installation[:])
		sealingKey := digest(data, "codename/identity/seal/v1", installation[:])
		defer clear(sealingKey[:])
		var err error
		service.sealer, err = newSealer(sealingKey[:])
		return err
	})
	if err != nil {
		return nil, errcode.New(errcode.PLATFORM001, err)
	}
	// The dummy record keeps unknown-account password checks on the same work path.
	dummy, _ := service.credential(loginPrefix)
	defer dummy.Destroy()
	service.dummyPHC, err = passwordHash(dummy)
	if err != nil {
		return nil, err
	}
	return service, nil
}

func subtleZero(data []byte) bool {
	var combined byte
	for _, value := range data {
		combined |= value
	}
	return combined == 0
}

func validAccount(account string) bool {
	return len(account) > 0 && len(account) <= 254 && utf8.ValidString(account) &&
		strings.IndexFunc(account, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

func (s *Service) newID() (work.ID, error) {
	id, err := s.ids.New()
	if err != nil || id == (work.ID{}) {
		return work.ID{}, errcode.New(errcode.PLATFORM001, err)
	}
	return id, nil
}

type attempts struct {
	mu         sync.Mutex
	window     int64
	total      int
	perSubject map[work.Digest]int
}

func (a *attempts) allow(now time.Time, key work.Digest) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	minute := now.Unix() / 60
	if a.perSubject == nil || minute > a.window {
		a.window = minute
		a.total = 0
		a.perSubject = make(map[work.Digest]int)
	}
	if a.total >= 120 || a.perSubject[key] >= 8 {
		return false
	}
	a.total++
	a.perSubject[key]++
	return true
}

func (s *Service) limit(key []byte) error {
	if !s.budget.allow(s.clock.Now(), s.mac("attempt", key)) {
		return errcode.AUTH004
	}
	return nil
}

func (s *Service) withPassword(fn func() error) error {
	select {
	case s.passwordWork <- struct{}{}:
		defer func() { <-s.passwordWork }()
		return fn()
	default:
		return errcode.AUTH004
	}
}

func (s *Service) record(ctx context.Context, rows Rows, subject model.SubjectID, action model.Action, code errcode.Code) error {
	event, err := audit.NewIdentityEvent(ctx, s.installation, subject, action, code)
	if err != nil {
		return err
	}
	return rows.AppendIdentityEvent(ctx, event)
}

func (s *Service) mutate(ctx context.Context, action model.Action, subject model.SubjectID, fn func(context.Context, Rows) (model.SubjectID, error)) error {
	err := s.store.InIdentityTx(ctx, s.installation, func(txCtx context.Context, rows Rows) error {
		who, err := fn(txCtx, rows)
		if err != nil {
			return err
		}
		return s.record(txCtx, rows, who, action, "")
	})
	if code := errcode.Of(err); err != nil && code != errcode.PLATFORM001 && code != errcode.PLATFORM002 {
		return s.reject(ctx, action, subject, err)
	}
	return err
}

func (s *Service) reject(ctx context.Context, action model.Action, subject model.SubjectID, denial error) error {
	err := s.store.InIdentityTx(ctx, s.installation, func(txCtx context.Context, rows Rows) error {
		return s.record(txCtx, rows, subject, action, errcode.Of(denial))
	})
	if err != nil {
		return errcode.New(errcode.PLATFORM001, err)
	}
	return denial
}
