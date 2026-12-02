package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_FileAndDefaults(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := os.WriteFile(filepath.Join(dir, "valid"), []byte(`{"requestTimeout":"3s","maxRequestBytes":32}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "public"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "large"), []byte(strings.Repeat(" ", maxFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("valid", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	config, err := Load(t.Context(), root, "valid")
	if err != nil || config.ManagementAddress != Defaults().ManagementAddress || config.RequestTimeout != "3s" || config.MaxRequestBytes != 32 {
		t.Fatalf("valid load: %+v, %v", config, err)
	}
	for _, tc := range []struct {
		name string
		want error
	}{
		{"missing", ErrFile}, {"public", ErrFile}, {"large", ErrFile}, {"link", ErrFile},
		{".", ErrPath}, {"../valid", ErrPath},
	} {
		if _, err := Load(t.Context(), root, tc.name); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, wanted %v", tc.name, err, tc.want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Load(ctx, root, "valid"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled load: %v", err)
	}
}

func TestDecode_StrictValues(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  error
	}{
		{`{}`, nil},
		{`null`, ErrDecode},
		{`{} {}`, ErrDecode},
		{`{"unknown":"secret-fixture"}`, ErrDecode},
		{`{"maxRequestBytes":2,"maxRequestBytes":1}`, ErrDecode},
		{`{"requestTimeout":null}`, ErrDecode},
		{`{"requestTimeout":123}`, ErrDecode},
		{`{"databaseDSNFile":"\ud800"}`, ErrDecode},
		{`{"requestTimeout":"45s"}`, ErrValues},
		{`{"requestTimeout":"invalid"}`, ErrValues},
		{`{"managementAddress":"0.0.0.0:7400"}`, ErrValues},
		{`{"metricsAddress":"127.0.0.1:7400"}`, ErrValues},
		{`{"maxRequestBytes":1048577}`, ErrValues},
		{`{"tlsCertificateFile":"cert.pem"}`, ErrValues},
		{`{"databaseDSNFile":"../secret"}`, ErrPath},
		{`{"databaseDSNFile":"db/secret","tlsCertificateFile":"tls/cert","tlsKeyFile":"tls/key"}`, nil},
	} {
		if _, err := decode([]byte(tc.input)); !errors.Is(err, tc.want) || (err != nil && strings.Contains(err.Error(), "secret-fixture")) {
			t.Errorf("decode(%s) = %v, want %v", tc.input, err, tc.want)
		}
	}
}
