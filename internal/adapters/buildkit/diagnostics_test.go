package buildkit

import (
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestFailedBuildCommandKeepsRedactedStderrTail(t *testing.T) {
	long := strings.Repeat("x", stderrBudget)
	for _, tc := range []struct {
		name, failAt, stderr, want string
		secret                     bool
	}{
		{name: "prune", failAt: "prune", stderr: long + "\nAuthorization: Bearer leaked\nerror: failed to prune\n",
			want: "buildctl prune: "},
		{name: "build", failAt: "export", stderr: long + "\nerror: process did not complete successfully: exit code: 1\n",
			want: "buildctl build: "},
		{name: "known secret", failAt: "prune", stderr: "error: canary-material\n", want: "buildctl prune: [REDACTED]", secret: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			builder, request := testBuild(t, &argvFixture{failAt: tc.failAt, stderr: tc.stderr})
			if tc.secret {
				material := secretvalue.New([]byte("canary-material"))
				t.Cleanup(material.Destroy)
				request.Secrets = map[string]secretvalue.Value{"fixture": material}
			}
			_, err := builder.Build(t.Context(), request)
			diagnostic := FailureDiagnostic(err)
			lines := strings.Split(strings.TrimSpace(tc.stderr), "\n")
			if !errors.Is(err, errFake) || !strings.HasPrefix(diagnostic, tc.want) || len(diagnostic) > len(tc.want)+stderrBudget ||
				strings.Contains(diagnostic, "leaked") || strings.Contains(diagnostic, "canary-material") ||
				(!tc.secret && !strings.HasSuffix(diagnostic, "| "+lines[len(lines)-1])) {
				t.Fatalf("diagnostic = %q, err = %v", diagnostic, err)
			}
		})
	}
}
