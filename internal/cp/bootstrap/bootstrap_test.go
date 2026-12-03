package bootstrap

import (
	"errors"
	"flag"
	"testing"
)

func TestConfiguration_ValidRoles(t *testing.T) {
	for _, role := range []string{"api", "gateway", "worker", "signer"} {
		t.Run(role, func(t *testing.T) {
			actual, err := configuration([]string{"--role", role}, 1000, 1000)
			if err != nil || actual != role {
				t.Fatalf("configuration = %q, %v", actual, err)
			}
		})
	}
}

func TestConfiguration_Refusals(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		uid  int
		euid int
		want error
	}{
		{"root", []string{"--role", "worker"}, 0, 0, errRoot},
		{"effective root", []string{"--role", "worker"}, 1000, 0, errRoot},
		{"real root", []string{"--role", "worker"}, 0, 1000, errRoot},
		{"role missing", nil, 1000, 1000, errUsage},
		{"flag value missing", []string{"--role"}, 1000, 1000, errUsage},
		{"role unknown", []string{"--role", "all"}, 1000, 1000, errUsage},
		{"positional argument", []string{"--role", "api", "extra"}, 1000, 1000, errUsage},
		{"root help", []string{"--help"}, 0, 0, flag.ErrHelp},
	} {
		t.Run(test.name, func(t *testing.T) {
			role, err := configuration(test.args, test.uid, test.euid)
			if role != "" || !errors.Is(err, test.want) {
				t.Fatalf("configuration = %q, %v; want empty role, %v", role, err, test.want)
			}
		})
	}
}

func TestWorkerRejectsLegacyInstallationSettings(t *testing.T) {
	for _, name := range []string{"CODENAME_INSTALLATION_ID", "CODENAME_DATABASE_DSN_FILE",
		"CODENAME_WORKER_PRINCIPAL_ID", "CODENAME_CHECKPOINT_WORKER_ONLY"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "must-not-be-logged")
			_, _, err := (productConfig{}).configuredProductWorker("")
			if err == nil || err.Error() != "worker uses its role configuration file instead of "+name {
				t.Fatalf("unexpected worker configuration error: %v", err)
			}
		})
	}
}
