package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
)

// R6DRO-013: under the upgrade write hold a user update passes only when it
// raises the last used TOTP step and leaves every other field as it was.
func TestUPF11UserUpdateRecordsOnlyTheTOTPStep(t *testing.T) {
	current := identity.User{ID: model.SubjectID{1}, Account: "alice", PasswordPHC: "phc", TOTPCiphertext: []byte{1},
		LastTOTPStep: 5, CredentialGeneration: 2}
	for name, change := range map[string]struct {
		edit    func(*identity.User)
		records bool
	}{
		"used TOTP step":        {func(*identity.User) {}, true},
		"unchanged":             {func(u *identity.User) { u.LastTOTPStep-- }, false},
		"TOTP replay":           {func(u *identity.User) { u.LastTOTPStep -= 2 }, false},
		"other user":            {func(u *identity.User) { u.ID = model.SubjectID{2} }, false},
		"account":               {func(u *identity.User) { u.Account = "mallory" }, false},
		"password":              {func(u *identity.User) { u.PasswordPHC = "other" }, false},
		"MFA":                   {func(u *identity.User) { u.TOTPCiphertext = []byte{2} }, false},
		"credential revocation": {func(u *identity.User) { u.CredentialGeneration++ }, false},
		"credential rollback":   {func(u *identity.User) { u.CredentialGeneration-- }, false},
		"disable":               {func(u *identity.User) { u.Disabled = true }, false},
	} {
		next := current
		next.LastTOTPStep++
		change.edit(&next)
		if recordsTOTPStep(current, next) != change.records {
			t.Errorf("%s: recordsTOTPStep = %v", name, !change.records)
		}
	}
	disabled := current
	disabled.Disabled = true
	enabled := current
	enabled.LastTOTPStep++
	if recordsTOTPStep(disabled, enabled) {
		t.Error("re-enabling an account passed the upgrade write hold")
	}
}
