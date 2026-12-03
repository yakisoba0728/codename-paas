package postgres

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestProviderMaterialActionPurposeBinding(t *testing.T) {
	binding := ProviderMaterialBinding{
		Step: 1, Account: materialTestID(1), Target: materialTestID(2), Generation: 1,
		Version: ports.SecretVersionRef{SecretID: materialTestID(3), VersionID: materialTestID(4), Purpose: "connector"},
	}
	step := ports.StepKey{Step: 1}
	for _, action := range []string{"planTunnelConnect", "planTunnelRotate", "planServerAdd", "planSecretSet"} {
		want := action == "planTunnelConnect" || action == "planTunnelRotate"
		if got := binding.matches(step, binding.Version, action); got != want {
			t.Errorf("%s approved = %t, want %t", action, got, want)
		}
	}
	wantError(t, materialRowError(pgx.ErrNoRows), errcode.SECRET001)
	wantError(t, materialWriteResult(nil), errcode.SECRET001)
	cause := errors.New("database error")
	wantError(t, materialWriteResult(cause), cause)
}
