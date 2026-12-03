//go:build linux

package update

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/validate"
)

type SignatureVerifier func(context.Context, string, string) error

type KeylessPolicy struct {
	Executable  string `json:"executable"`
	Identity    string `json:"identity"`
	Issuer      string `json:"issuer"`
	TrustedRoot string `json:"trustedRoot"`
}

func (p KeylessPolicy) verifier() (SignatureVerifier, error) {
	if p.Identity == "" || p.Issuer == "" || !filepath.IsAbs(p.TrustedRoot) {
		return nil, ErrPolicy
	}
	fixed := []string{"verify-blob", "--certificate-identity", p.Identity, "--certificate-oidc-issuer", p.Issuer, "--trusted-root", p.TrustedRoot, "--offline", "--bundle"}
	cmd, err := execargv.Approve(execargv.Policy{
		Path: p.Executable, Directory: "/", Timeout: 30 * time.Second, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool {
			return len(args) == len(fixed)+2 && slices.Equal(args[:len(fixed)], fixed) &&
				filepath.IsAbs(args[len(fixed)]) && filepath.IsAbs(args[len(fixed)+1])
		},
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, binary, bundle string) error {
		_, err := cmd.Run(ctx, nil, append(slices.Clone(fixed), bundle, binary)...)
		return err
	}, nil
}

// ReadFile reads a bounded local installation file with safe ownership and mode.
func ReadFile(name string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !validate.OwnedByRootOrUser(info) ||
		info.Mode().Perm()&0o022 != 0 || info.Size() > limit {
		return nil, ErrPolicy
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(raw)) > limit {
		return nil, ErrPolicy
	}
	return raw, err
}
