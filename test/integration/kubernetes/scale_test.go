//go:build integration

package kubernetes_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
)

func TestScaleServingRevisionOnK3s(t *testing.T) {
	namespace := os.Getenv("R3B_NAMESPACE")
	if namespace == "" {
		t.Skip("run test/integration/kubernetes/run.sh for a disposable k3s fixture")
	}
	if !strings.HasPrefix(namespace, "cdn-it-") {
		t.Fatal("runtime fixture requires a cdn-it- namespace")
	}
	adminREST, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	ns, err := admin.CoreV1().Namespaces().Get(t.Context(), namespace, meta.GetOptions{})
	check(t, err)
	if ns.Labels["codename.example/test-run"] != namespace {
		t.Fatal("runtime fixture namespace has no matching ownership label")
	}
	restricted, err := testkit.K3sServiceAccount(t.Context(), admin, adminREST, namespace, os.Getenv("R3B_CONNECTOR"))
	check(t, err)
	connector, err := client.NewForConfig(restricted)
	check(t, err)
	config := runtimeConfig(t, admin, namespace)
	executor, err := adapter.New(restricted, config)
	check(t, err)
	app := fixturePlacement(config.Target)
	app.Resource.ID, app.ApplicationID = work.ID{91}, work.ID{91}
	app.Kubernetes.Hostname = ""
	stage(t, executor, config, app)
	stable := readService(t, connector, namespace, app.Resource)
	deployments := connector.AppsV1().Deployments(namespace)
	for _, replicas := range []int32{2, 1} {
		app = nextPlacement(app, app.RevisionID)
		app.Kubernetes.Replicas = replicas
		stage(t, executor, config, app)
		check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 25*time.Second, true, func(ctx context.Context) (bool, error) {
			items, err := deployments.List(ctx, meta.ListOptions{LabelSelector: "codename.example/resource=" + app.Resource.ID.String() + "," + revisionLabel + "=" + app.RevisionID.String()})
			if err != nil || len(items.Items) != 1 {
				return false, err
			}
			row := items.Items[0]
			return row.Spec.Replicas != nil && *row.Spec.Replicas == replicas &&
				row.Status.ObservedGeneration >= row.Generation && row.Status.ReadyReplicas == replicas, nil
		}))
		current := readService(t, connector, namespace, app.Resource)
		if current.UID != stable.UID || current.Spec.Selector[revisionLabel] != app.RevisionID.String() {
			t.Fatal("같은 리비전의 스케일이 기존 서비스 선택기를 변경했습니다")
		}
	}
}
