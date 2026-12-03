package execargv

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// shellNamed copies the fixture executable under a shell name in the approved directory.
func shellNamed(t *testing.T, policy Policy) Policy {
	t.Helper()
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
	return policy
}

// rejectedPolicy requires Approve to refuse policy and returns the handle that Run must also refuse.
func rejectedPolicy(t *testing.T, policy Policy) ApprovedExecutable {
	t.Helper()
	executable, err := Approve(policy)
	if !errors.Is(err, ErrPolicy) {
		t.Fatalf("policy approved: %v", err)
	}
	return executable
}

// TestCriticalAdvisoryFixedExecution runs every rejected argv through Run; the echo fixture prints on start.
func TestCriticalAdvisoryFixedExecution(t *testing.T) {
	base := []string{"-test.run=^TestArgvChild$", "--", "--argv-fixture", "echo"}
	for _, tc := range []struct {
		id     string
		attack func(*testing.T, Policy, ApprovedExecutable) (ApprovedExecutable, []string)
		want   error
	}{
		{"GHSA-5cvm-v3wv-2gw3", func(t *testing.T, policy Policy, _ ApprovedExecutable) (ApprovedExecutable, []string) {
			return rejectedPolicy(t, shellNamed(t, policy)), append(base, "shell")
		}, ErrPolicy},
		{"GHSA-9932-qg8x-pr32", func(t *testing.T, policy Policy, _ ApprovedExecutable) (ApprovedExecutable, []string) {
			policy.Env = append(policy.Env, "PGPASSWORD=synthetic-canary")
			return rejectedPolicy(t, policy), append(base, "environment")
		}, ErrPolicy},
		{"GHSA-qqrq-r9h4-x6wp", func(_ *testing.T, _ Policy, approved ApprovedExecutable) (ApprovedExecutable, []string) {
			return approved, append(base, "deploy", "--token=synthetic-canary")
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
			executable, args := tc.attack(t, policy, approved)
			result, err := executable.Run(t.Context(), []byte("in"), args...)
			if !errors.Is(err, tc.want) || len(result.Stdout)+len(result.Stderr) != 0 {
				t.Fatalf("attack result %+v, %v; want %v", result, err, tc.want)
			}
			t.Logf("Run rejected with %q; fixture start output absent (stdout %d, stderr %d bytes)", err, len(result.Stdout), len(result.Stderr))
		})
	}
}
