package pki_test

import (
	"context"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/ports"
)

type workStore struct {
	auth        signer.WorkAuthority
	proposal    signer.Proposal
	attempts    signer.Attempts
	result      ports.SignedEnvelope
	commitError error
	writes      int
}

func (s *workStore) InStep(ctx context.Context, _ ports.StepKey, run func(context.Context, signer.WorkTx) error) error {
	candidate := *s
	if err := run(ctx, &candidate); err != nil {
		return err
	}
	if s.commitError != nil {
		return s.commitError
	}
	*s = candidate
	return nil
}

func (s *workStore) Authority(context.Context) (signer.WorkAuthority, error) {
	return s.auth, nil
}

func (s *workStore) Proposal(context.Context) (signer.Proposal, error) {
	return s.proposal, nil
}

func (s *workStore) Attempts(context.Context) (signer.Attempts, error) {
	return s.attempts, nil
}

func (s *workStore) StoreEnvelope(_ context.Context, wire ports.SignedEnvelope) error {
	s.writes++
	s.result = wire
	s.attempts.Latest = wire
	return nil
}
