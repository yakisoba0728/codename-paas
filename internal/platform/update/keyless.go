//go:build linux

package update

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

type SignatureVerifier func(context.Context, string, string) error

const maxTrustedRoot = 4 << 20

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
		// The trusted root passes the same file checks as the TUF root anchor.
		if _, err := ReadFile(p.TrustedRoot, maxTrustedRoot); err != nil {
			return errors.Join(ErrPolicy, err)
		}
		_, err := cmd.Run(ctx, nil, append(slices.Clone(fixed), bundle, binary)...)
		return err
	}, nil
}
