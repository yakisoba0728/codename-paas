package kubernetes

import (
	"context"
	"maps"
	"strconv"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	namespacePageSize    = 100
	namespaceReviewLimit = 200
	rbacIncomplete       = "rbac_incomplete"
	rbacPermissions      = "rbac_permissions"
)

type namespaceSnapshot struct {
	resourceVersion uint64
	uids            map[string]types.UID
}

type namespaceWatch struct {
	ctx  context.Context
	stop context.CancelFunc
}

func (guard *namespaceWatch) valid() bool { return guard.ctx.Err() == nil }

// listNamespaces requires one complete, consistent snapshot. A continued
// list is never restarted partway through a proof.
func (e *Executor) listNamespaces(ctx context.Context) (namespaceSnapshot, bool) {
	result := namespaceSnapshot{uids: make(map[string]types.UID)}
	options := meta.ListOptions{Limit: namespacePageSize}
	tokens := make(map[string]bool)
	for range namespaceReviewLimit/namespacePageSize + 1 {
		page, err := e.kube.CoreV1().Namespaces().List(ctx, options)
		if err != nil || page == nil || !result.addPage(page) {
			return namespaceSnapshot{}, false
		}
		if page.Continue == "" {
			return result, page.RemainingItemCount == nil || *page.RemainingItemCount == 0
		}
		if tokens[page.Continue] || len(page.Items) == 0 {
			return namespaceSnapshot{}, false
		}
		tokens[page.Continue] = true
		options.Continue = page.Continue
	}
	return namespaceSnapshot{}, false
}

func (s *namespaceSnapshot) addPage(page *core.NamespaceList) bool {
	rv, err := strconv.ParseUint(page.ResourceVersion, 10, 64)
	if err != nil || rv == 0 || s.resourceVersion != 0 && s.resourceVersion != rv ||
		len(s.uids)+len(page.Items) > namespaceReviewLimit {
		return false
	}
	s.resourceVersion = rv
	for _, namespace := range page.Items {
		if namespace.Name == "" || namespace.UID == "" || s.uids[namespace.Name] != "" {
			return false
		}
		s.uids[namespace.Name] = namespace.UID
	}
	return true
}

func (e *Executor) watchNamespaces(ctx, lifetime context.Context, snapshot namespaceSnapshot) *namespaceWatch {
	watchCtx, stop := context.WithCancel(lifetime)
	guard := &namespaceWatch{ctx: watchCtx, stop: stop}
	ready := make(chan struct{})
	go e.monitorNamespaces(snapshot, guard, ready)
	select {
	case <-ctx.Done():
	case <-watchCtx.Done():
	case <-ready:
		return guard
	}
	stop()
	return nil
}

func (e *Executor) monitorNamespaces(snapshot namespaceSnapshot, guard *namespaceWatch, ready chan<- struct{}) {
	defer guard.stop()
	stream, err := e.kube.CoreV1().Namespaces().Watch(guard.ctx, meta.ListOptions{
		ResourceVersion: strconv.FormatUint(snapshot.resourceVersion, 10), AllowWatchBookmarks: true,
		TimeoutSeconds: new(int64(evidenceLifetime / time.Second)),
	})
	if err != nil || stream == nil {
		return
	}
	defer stream.Stop()
	close(ready)
	for {
		select {
		case <-guard.ctx.Done():
			return
		case event, open := <-stream.ResultChan():
			if !open || !snapshot.acceptEvent(event) {
				return
			}
		}
	}
}

func (s *namespaceSnapshot) acceptEvent(event watch.Event) bool {
	namespace, ok := event.Object.(*core.Namespace)
	if !ok || namespace == nil {
		return false
	}
	rv, err := strconv.ParseUint(namespace.ResourceVersion, 10, 64)
	if err != nil || rv < s.resourceVersion {
		return false
	}
	if event.Type != watch.Bookmark && (event.Type != watch.Modified || rv == s.resourceVersion ||
		namespace.UID == "" || s.uids[namespace.Name] != namespace.UID) {
		return false
	}
	s.resourceVersion = rv
	return true
}

func (e *Executor) verifyNamespaceRBAC(ctx, lifetime context.Context) (*namespaceWatch, string) {
	snapshot, ok := e.listNamespaces(ctx)
	if !ok || snapshot.uids[e.config.Namespace] == "" ||
		e.config.Profile == runtime.ProfileGateway && snapshot.uids[e.config.GatewayNamespace] == "" {
		return nil, rbacIncomplete
	}
	guard := e.watchNamespaces(ctx, lifetime, snapshot)
	if guard == nil {
		return nil, rbacIncomplete
	}
	if issue := e.reviewNamespaceRules(ctx, snapshot.uids); issue != "" {
		guard.stop()
		return nil, issue
	}
	// Confirm the set after the reviews as well. The watch can observe changes
	// while the reviews run or when the proof is used later.
	latest, complete := e.listNamespaces(ctx)
	if !complete || latest.resourceVersion < snapshot.resourceVersion || !maps.Equal(latest.uids, snapshot.uids) || !guard.valid() {
		guard.stop()
		return nil, rbacIncomplete
	}
	return guard, ""
}
