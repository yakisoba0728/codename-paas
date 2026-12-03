package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"encoding/json/jsontext"
	"encoding/json/v2"

	"github.com/codename-dev/codename/internal/platform/validate"
)

const maxFileBytes = 64 << 10

var (
	ErrPath   = errors.New("configuration path is invalid")
	ErrFile   = errors.New("configuration file must be owner-only, owned by root or the effective user, regular and within the size limit")
	ErrDecode = errors.New("configuration must be a JSON object with known, unique, non-null fields")
	ErrValues = errors.New("configuration values are out of range")
)

// Config holds shared server defaults. Credential fields are paths relative to the trusted configuration root.
type Config struct {
	ManagementAddress  string `json:"managementAddress"`
	MetricsAddress     string `json:"metricsAddress"`
	RequestTimeout     string `json:"requestTimeout"`
	MaxRequestBytes    int64  `json:"maxRequestBytes"`
	DatabaseDSNFile    string `json:"databaseDSNFile"`
	TLSCertificateFile string `json:"tlsCertificateFile"`
	TLSKeyFile         string `json:"tlsKeyFile"`
}

// Defaults keeps management and metrics on loopback until explicitly configured.
func Defaults() Config {
	return Config{
		ManagementAddress: "127.0.0.1:7400", MetricsAddress: "127.0.0.1:9464",
		RequestTimeout: "15s", MaxRequestBytes: 1 << 20,
	}
}

// Validate checks listener separation, limits, and credential file references.
func (config Config) Validate() error {
	management, managementErr := netip.ParseAddrPort(config.ManagementAddress)
	metrics, metricsErr := netip.ParseAddrPort(config.MetricsAddress)
	if managementErr != nil || metricsErr != nil || !management.Addr().IsLoopback() ||
		!metrics.Addr().IsLoopback() || management.Port() == 0 || metrics.Port() == 0 || management.Port() == metrics.Port() {
		return ErrValues
	}
	timeout, err := time.ParseDuration(config.RequestTimeout)
	if err != nil || timeout < time.Second || timeout > 15*time.Second ||
		validate.IntRange(config.MaxRequestBytes, 1, 1<<20) != nil {
		return ErrValues
	}
	if (config.TLSCertificateFile == "") != (config.TLSKeyFile == "") {
		return ErrValues
	}
	for _, path := range []string{config.DatabaseDSNFile, config.TLSCertificateFile, config.TLSKeyFile} {
		if path != "" && validate.RelativePath(path) != nil {
			return ErrPath
		}
	}
	return nil
}

// Load reads a bounded JSON file from an already trusted configuration directory. The file must belong to root or the effective user.
func Load(ctx context.Context, root *os.Root, name string) (Config, error) {
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	if root == nil || validate.RelativePath(name) != nil {
		return Config{}, ErrPath
	}
	data, err := readFile(root, name, privateFile)
	if err != nil {
		return Config{}, err
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	return decode(data)
}

// ReadPrivate loads one bounded owner-only file selected by an absolute configuration path.
func ReadPrivate(path string) ([]byte, error) {
	return readRestrictedFile(path, privateFile)
}

// ReadTLSKey also permits group read so a root-owned key can be shared with its service group.
func ReadTLSKey(path string) ([]byte, error) {
	return readRestrictedFile(path, func(info os.FileInfo) bool {
		return secretFile(info) && info.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky)&^os.FileMode(0o640) == 0
	})
}

func readRestrictedFile(path string, allowed func(os.FileInfo) bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrPath
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, ErrFile
	}
	defer func() { _ = root.Close() }()
	return readFile(root, filepath.Base(path), allowed)
}

// ReadPublic loads a bounded regular public configuration file.
func ReadPublic(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrPath
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, ErrFile
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(filepath.Base(path), readFlags, 0)
	if err != nil {
		return nil, ErrFile
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrFile
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil || len(data) > maxFileBytes {
		return nil, ErrFile
	}
	return data, nil
}

func readFile(root *os.Root, name string, allowed func(os.FileInfo) bool) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !allowed(info) {
		return nil, ErrFile
	}
	file, err := root.OpenFile(name, readFlags, 0)
	if err != nil {
		return nil, ErrFile
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !allowed(opened) || !os.SameFile(info, opened) {
		return nil, ErrFile
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil || len(data) > maxFileBytes {
		return nil, ErrFile
	}
	return data, nil
}

func privateFile(info os.FileInfo) bool {
	return secretFile(info) && (info.Mode().Perm() == 0o600 || info.Mode().Perm() == 0o400)
}

func secretFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && validate.OwnedByRootOrUser(info) && info.Size() <= maxFileBytes
}

func decode(data []byte) (Config, error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return Config{}, ErrDecode
	}
	for _, value := range fields {
		if bytes.Equal(value, []byte("null")) {
			return Config{}, ErrDecode
		}
	}
	config := Defaults()
	if err := json.Unmarshal(data, &config, json.RejectUnknownMembers(true)); err != nil {
		return Config{}, ErrDecode
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}
