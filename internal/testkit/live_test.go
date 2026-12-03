//go:build integration

package testkit_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/internal/testkit"
)

func TestPostgres_Bundle(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close(context.Background()) }()
	var version string
	if err := connection.QueryRow(ctx, "SHOW server_version_num").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != "180007" {
		t.Fatalf("PostgreSQL server version %s", version)
	}
	if _, err := connection.Exec(ctx, "CREATE TEMP TABLE b2_probe(v int); INSERT INTO b2_probe VALUES(42)"); err != nil {
		t.Fatal(err)
	}
	var value int
	if err := connection.QueryRow(ctx, "SELECT v FROM b2_probe").Scan(&value); err != nil || value != 42 {
		t.Fatalf("PostgreSQL round trip value %d, error %v", value, err)
	}
}

func TestDinD_IndependentDaemons(t *testing.T) {
	ctx, nodes := testkit.DinD(t)
	seen := make(map[string]bool)
	for _, node := range nodes {
		identity, err := node.Docker(ctx, "info", "--format", "{{.ID}}")
		if err != nil || identity == "" || seen[identity] {
			t.Fatalf("duplicate or invalid daemon identity: %q (%v)", identity, err)
		}
		seen[identity] = true
		version, err := node.Docker(ctx, "version", "--format", "{{.Server.Version}}/{{.Server.APIVersion}}")
		if err != nil || !strings.HasPrefix(version, "29.10.1/") {
			t.Fatalf("invalid negotiated Docker version %q (%v)", version, err)
		}
		mustDocker(t, ctx, node, "run", "-d", "--pull=never", "--name", node.Name+"-app", node.ImageID, "sleep", "600")
	}
	for _, node := range nodes {
		if active := mustDocker(t, ctx, node, "ps", "-a", "--format", "{{.Names}} {{.State}}"); active != node.Name+"-app running" {
			t.Fatalf("unexpected container state %q", active)
		}
		mustDocker(t, ctx, node, "rm", "-f", node.Name+"-app")
		if active := mustDocker(t, ctx, node, "ps", "-a", "-q"); active != "" {
			t.Fatalf("nested containers remain: %q", active)
		}
	}
}

func mustDocker(t *testing.T, ctx context.Context, node testkit.DinDNode, args ...string) string {
	t.Helper()
	result, err := node.Docker(ctx, args...)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestK3s_NamespaceBoundary(t *testing.T) {
	ctx, namespace := testkit.K3s(t)
	configMaps := namespace.Client.ConfigMaps(namespace.Name)
	created, err := configMaps.Create(ctx, &core.ConfigMap{
		ObjectMeta: meta.ObjectMeta{Name: "probe"}, Data: map[string]string{"value": "ok"},
	}, meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := configMaps.Get(ctx, "probe", meta.GetOptions{})
	if err != nil || result.UID == "" || result.UID != created.UID || result.Data["value"] != "ok" {
		t.Fatalf("config map round trip failed: %v", err)
	}
	for _, check := range []struct {
		name string
		run  func() error
	}{
		{"cross-namespace-configmaps", func() error {
			_, err := namespace.Client.ConfigMaps("kube-system").List(ctx, meta.ListOptions{})
			return err
		}},
		{"secrets", func() error {
			_, err := namespace.Client.Secrets(namespace.Name).List(ctx, meta.ListOptions{})
			return err
		}},
		{"namespaces", func() error {
			_, err := namespace.Client.Namespaces().List(ctx, meta.ListOptions{})
			return err
		}},
	} {
		if err := check.run(); !apierrors.IsForbidden(err) {
			t.Fatalf("limited kubeconfig must receive forbidden for %s, got %v", check.name, err)
		}
		t.Logf("IR0_K3S_FORBIDDEN %s", check.name)
	}
	t.Logf("IR0_K3S_ROUND_TRIP %s %s %s %s", os.Getenv("CODENAME_IR0_GATE_ID"), namespace.Name, namespace.UID, result.UID)
}
