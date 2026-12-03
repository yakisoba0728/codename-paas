package execargv

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCriticalAdvisoryFixedExecution(t *testing.T) {
	base := []string{"-test.run=^TestArgvChild$", "--", "--argv-fixture", "echo"}
	for _, tc := range []struct {
		id     string
		attack func(*testing.T, Policy, ApprovedExecutable) (Result, error)
		want   error
	}{
		{"GHSA-5cvm-v3wv-2gw3", func(t *testing.T, policy Policy, _ ApprovedExecutable) (Result, error) {
			root, err := os.OpenRoot(policy.Directory)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			binary, err := root.ReadFile(filepath.Base(policy.Path))
			if err != nil || root.WriteFile("sh", binary, 0o700) != nil {
				t.Fatalf("copy fixture as a shell name: %v", err)
			}
			policy.Path = filepath.Join(policy.Directory, "sh")
			_, err = Approve(policy)
			return Result{}, err
		}, ErrPolicy},
		{"GHSA-9932-qg8x-pr32", func(_ *testing.T, policy Policy, _ ApprovedExecutable) (Result, error) {
			policy.Env = append(policy.Env, "PGPASSWORD=synthetic-canary")
			_, err := Approve(policy)
			return Result{}, err
		}, ErrPolicy},
		{"GHSA-qqrq-r9h4-x6wp", func(t *testing.T, _ Policy, approved ApprovedExecutable) (Result, error) {
			return approved.Run(t.Context(), nil, append(base, "deploy", "--token=synthetic-canary")...)
		}, ErrArgs},
	} {
		t.Run("CT-POL-01/"+tc.id, func(t *testing.T) {
			policy := argvPolicy(t)
			approved, err := Approve(policy)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := approved.Run(t.Context(), []byte("in"), append(base, "control")...); err != nil ||
				string(result.Stdout) != "control:in:C:" {
				t.Fatalf("control argv: %q, %v", result.Stdout, err)
			}
			result, err := tc.attack(t, policy, approved)
			if !errors.Is(err, tc.want) || len(result.Stdout)+len(result.Stderr) != 0 {
				t.Fatalf("attack result %+v, %v; want %v", result, err, tc.want)
			}
			t.Logf("rejected with %q before any process started", err)
		})
	}
}
