package identity

import (
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// AuthFailure carries audit metadata without granting an authenticated principal.
type AuthFailure struct {
	Reason                   string
	Credential, Organization work.ID
	Subject                  model.SubjectID
}

func (e *AuthFailure) Error() string { return errcode.AUTH001.Error() }

func (e *AuthFailure) Unwrap() error { return errcode.AUTH001 }

func rejectedCredential(reason string) error {
	return &AuthFailure{Reason: reason}
}

func inactiveCredential(id, org work.ID, subject model.SubjectID) error {
	return &AuthFailure{Reason: "inactive", Credential: id, Organization: org, Subject: subject}
}

func revokedCredential(id, org work.ID, subject model.SubjectID) error {
	return &AuthFailure{Reason: "revoked", Credential: id, Organization: org, Subject: subject}
}
