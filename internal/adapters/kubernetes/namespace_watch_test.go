package kubernetes

import (
	"context"
	"slices"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

func namespaceItem(name, uid, rv string) core.Namespace {
	return core.Namespace{ObjectMeta: meta.ObjectMeta{Name: name, UID: types.UID(uid), ResourceVersion: rv}}
}

func TestNamespaceProofRequiresAllPagesFromOneSnapshot(t *testing.T) {
	for _, test := range []struct {
		name, next, version string
		remaining           *int64
		allow               bool
	}{
		{"complete", "second", "40", nil, true},
		{"lost continuation", "", "40", new(int64(1)), false},
		{"different snapshot", "second", "41", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := fake.NewClientset()
			client.PrependReactor("list", "namespaces", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
				options := action.(k8stesting.ListActionImpl).GetListOptions()
				if options.Continue == "" {
					return true, &core.NamespaceList{ListMeta: meta.ListMeta{
						ResourceVersion: "40", Continue: test.next, RemainingItemCount: test.remaining,
					}, Items: []core.Namespace{namespaceItem("fixture", "fixture-uid", "36")}}, nil
				}
				if options.Continue != "second" || options.Limit != namespacePageSize {
					t.Fatalf("list continuation lost: %+v", options)
				}
				return true, &core.NamespaceList{ListMeta: meta.ListMeta{ResourceVersion: test.version},
					Items: []core.Namespace{namespaceItem("third", "third-uid", "39")}}, nil
			})
			snapshot, ok := (&Executor{kube: client}).listNamespaces(t.Context())
			if ok != test.allow || ok && (len(snapshot.uids) != 2 || snapshot.uids["third"] != "third-uid") {
				t.Fatalf("namespace snapshot = %+v, usable=%t", snapshot, ok)
			}
		})
	}
}

func TestNamespaceWatchInvalidatesCachedRBAC(t *testing.T) {
	for _, test := range []struct {
		name      string
		interrupt func(*watch.RaceFreeFakeWatcher)
	}{
		{"connection closed", func(stream *watch.RaceFreeFakeWatcher) { stream.Stop() }},
		{"resource version expired", func(stream *watch.RaceFreeFakeWatcher) { stream.Error(&meta.Status{Code: 410}) }},
		{"namespace created", func(stream *watch.RaceFreeFakeWatcher) {
			item := namespaceItem("third", "third-uid", "41")
			stream.Add(&item)
		}},
		{"namespace deleted", func(stream *watch.RaceFreeFakeWatcher) {
			item := namespaceItem("fixture", "fixture-uid", "41")
			stream.Delete(&item)
		}},
		{"namespace replaced", func(stream *watch.RaceFreeFakeWatcher) {
			item := namespaceItem("fixture", "other", "41")
			stream.Modify(&item)
		}},
		{"old resource version", func(stream *watch.RaceFreeFakeWatcher) {
			item := namespaceItem("fixture", "fixture-uid", "39")
			stream.Modify(&item)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stream := watch.NewRaceFreeFake()
			client := fake.NewClientset()
			client.PrependWatchReactor("namespaces", func(action k8stesting.Action) (bool, watch.Interface, error) {
				if rv := action.(k8stesting.WatchAction).GetWatchRestrictions().ResourceVersion; rv != "40" {
					t.Errorf("watch starts at resource version %q", rv)
				}
				return true, stream, nil
			})
			ctx, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			snapshot := namespaceSnapshot{resourceVersion: 40, uids: map[string]types.UID{"fixture": "fixture-uid"}}
			guard := (&Executor{kube: client}).watchNamespaces(ctx, ctx, snapshot)
			if guard == nil || !guard.valid() {
				t.Fatal("watch did not start")
			}
			evidence := Evidence{ExpiresAt: time.Now().Add(time.Minute), RestrictedRBAC: true, namespaceWatch: guard}
			test.interrupt(stream)
			select {
			case <-guard.ctx.Done():
			case <-ctx.Done():
				t.Fatal("watch did not invalidate evidence")
			}
			if !slices.Contains(evidence.unproved(runtime.ProfileGateway, time.Now()), rbacIncomplete) {
				t.Fatal("stale RBAC still approved after a watch interruption")
			}
		})
	}
}

func TestNewNamespaceDuringRulesReviewPreventsAPartialProof(t *testing.T) {
	cluster := chartRBAC(runtime.ProfileGateway)
	executor := cluster.executor(runtime.ProfileGateway)
	client := executor.kube.(*fake.Clientset)
	stream := watch.NewRaceFreeFake()
	client.PrependWatchReactor("namespaces", func(k8stesting.Action) (bool, watch.Interface, error) { return true, stream, nil })
	page := &core.NamespaceList{ListMeta: meta.ListMeta{ResourceVersion: "40"}, Items: []core.Namespace{
		namespaceItem("fixture", "fixture-uid", "36"), namespaceItem("operator", "operator-uid", "37"),
	}}
	client.PrependReactor("list", "namespaces", func(k8stesting.Action) (bool, kuberuntime.Object, error) {
		return true, page.DeepCopy(), nil
	})
	client.PrependReactor("create", "selfsubjectrulesreviews", func(k8stesting.Action) (bool, kuberuntime.Object, error) {
		if page.ResourceVersion == "40" {
			third := namespaceItem("third", "third-uid", "41")
			page.Items = append(page.Items, third)
			page.ResourceVersion = "41"
			stream.Add(&third)
		}
		return false, nil, nil
	})
	if guard, issue := executor.verifyNamespaceRBAC(t.Context(), t.Context()); guard != nil || issue != rbacIncomplete {
		t.Fatalf("partial namespace proof: guard=%v, issue=%q", guard != nil, issue)
	}
}
