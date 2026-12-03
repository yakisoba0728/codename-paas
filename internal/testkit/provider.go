package testkit

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func SyntheticSecret(t *testing.T, value string) secretvalue.Value {
	t.Helper()
	secret := secretvalue.New([]byte(value))
	t.Cleanup(secret.Destroy)
	return secret
}

func CheckProviderFailure(t *testing.T, err error, status int, retryable, unknown bool) {
	t.Helper()
	var failure interface {
		Status() int
		Retryable() bool
		OutcomeUnknown() bool
		RetryAfter() time.Duration
	}
	if !errors.As(err, &failure) || failure.Status() != status || failure.Retryable() != retryable ||
		failure.OutcomeUnknown() != unknown || (status == 429 && failure.RetryAfter() != 4*time.Second) {
		t.Fatalf("unexpected provider classification: %v", err)
	}
}

func CheckSecretCanary(t *testing.T, canary string, values ...any) {
	t.Helper()
	var log bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	for _, value := range values {
		logger.Info("fixture", "value", value)
		if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), canary) {
			t.Fatal("provider value exposed the secret canary")
		}
	}
	if strings.Contains(log.String(), canary) {
		t.Fatal("structured log exposed the secret canary")
	}
}
