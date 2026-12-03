package postgres

import (
	"context"
	"net/url"
	"testing"
	"time"
)

func TestExternalInstallationRoleProbe(t *testing.T) {
	adminDSN := fixtureDSN(t, "test_admin")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	wantError(t, CheckExternalInstallation(ctx, adminDSN), ErrLoginInventory)
	wantError(t, CheckExternalInstallation(ctx, fixtureDSN(t, API)), ErrBackupRole)
	readOnly, err := url.Parse(adminDSN)
	requireOK(t, err)
	query := readOnly.Query()
	query.Set("default_transaction_read_only", "on")
	readOnly.RawQuery = query.Encode()
	wantError(t, CheckExternalInstallation(ctx, readOnly.String()), ErrExternalPrimary)
}
