package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
)

func TestUPF11UserUpdatesThatOnlyNarrow(t *testing.T) {
	current := identity.User{ID: model.SubjectID{1}, Account: "alice", PasswordPHC: "phc", TOTPCiphertext: []byte{1},
		LastTOTPStep: 5, CredentialGeneration: 2}
	for name, change := range map[string]struct {
		edit    func(*identity.User)
		narrows bool
	}{
		"unchanged":             {func(*identity.User) {}, true},
		"used TOTP step":        {func(u *identity.User) { u.LastTOTPStep++ }, true},
		"credential revocation": {func(u *identity.User) { u.CredentialGeneration++ }, true},
		"disable":               {func(u *identity.User) { u.Disabled = true }, true},
		"other user":            {func(u *identity.User) { u.ID = model.SubjectID{2} }, false},
		"account":               {func(u *identity.User) { u.Account = "mallory" }, false},
		"password":              {func(u *identity.User) { u.PasswordPHC = "other" }, false},
		"MFA":                   {func(u *identity.User) { u.TOTPCiphertext = []byte{2} }, false},
		"TOTP replay":           {func(u *identity.User) { u.LastTOTPStep-- }, false},
		"credential rollback":   {func(u *identity.User) { u.CredentialGeneration-- }, false},
	} {
		next := current
		change.edit(&next)
		if narrows(current, next) != change.narrows {
			t.Errorf("%s: narrows = %v", name, !change.narrows)
		}
	}
	disabled := current
	disabled.Disabled = true
	if narrows(disabled, current) {
		t.Error("re-enabling an account passed the upgrade write hold")
	}
}
