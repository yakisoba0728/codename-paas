//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dockerexec "github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/egress"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client"
)

func TestDockerPrivateImagePull(t *testing.T) {
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{
		Prefix: testkit.DinDRunPrefix(t, "privatepull"), UnixSocket: true,
	})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	selected := nodes[0]
	registryLab := labs[0].TLSRegistry(t, ctx)
	digest := publishPrivateFixture(t, ctx, selected.engine, registryLab.NestedHost+"/fixture/private",
		registryLab.PushToken, loadFixture(t, ctx, nodes, labs[0].ImageID))
	relay := redirectingRegistry(t, registryLab)
	host, port, endpoint := relay.address()
	repository := net.JoinHostPort(host, port) + "/fixture/private"
	ref := repository + "@sha256:" + digest.String()
	envelope := privateDockerWork(t, selected.target, repository, digest)
	roots := x509.NewCertPool()
	roots.AddCert(relay.origin.Certificate())
	roots.AddCert(relay.foreign.Certificate())
	executor := must(dockerexec.New(selected.engine, work.ID{1}, selected.target,
		dockerexec.Options{RegistryArchive: egress.TestRegistryEndpoint(host, port, endpoint, roots).WriteRegistryArchive}))

	if receipt, err := executor.Apply(ctx, envelope); err == nil || receipt.Code != string(errcode.RUN002) {
		t.Fatal("the node accepted private image work without credential delivery")
	}
	assertRejected := func(value secretvalue.Value) {
		t.Helper()
		receipt, err := executor.ApplyWithRegistryCredential(ctx, envelope, value)
		if err == nil || receipt.Code != string(errcode.RUN002) {
			t.Fatal("the node accepted a rejected private image")
		}
		if _, err := selected.engine.ImageInspect(ctx, ref); !errdefs.IsNotFound(err) {
			t.Fatal("a rejected private manifest reached the node's image store")
		}
		items := must(selected.engine.ContainerList(ctx, client.ContainerListOptions{All: true,
			Filters: client.Filters{}.Add("label", "codename.example/installation")}))
		if len(items.Items) != 0 {
			t.Fatal("the node started a workload from a rejected image")
		}
	}
	wrong := secretvalue.New([]byte("invalid-bearer"))
	defer wrong.Destroy()
	assertRejected(wrong)
	valid := secretvalue.New([]byte(registryLab.PullToken))
	defer valid.Destroy()
	relay.mode.Store(redirectRegistryBlob)
	assertRejected(valid)
	if relay.redirects.Load() == 0 || relay.foreignRequests.Load() != 0 || relay.foreignAuthorization.Load() != 0 {
		t.Fatal("the credentialed blob redirect was not rejected before reaching its other TLS origin")
	}
	relay.mode.Store(corruptRegistryBlob)
	assertRejected(valid)
	if relay.corruptions.Load() == 0 {
		t.Fatal("the registry's mismatched blob was not exercised")
	}

	relay.mode.Store(0)
	observed, err := executor.ApplyWithRegistryCredential(ctx, envelope, valid)
	check(t, err)
	if observed.Outcome != runtime.OutcomeObserved {
		t.Fatal("the node did not complete the approved digest pull")
	}
	if image := must(selected.engine.ImageInspect(ctx, ref)); image.ID == "" {
		t.Fatal("the real engine has no image for the exact approved digest")
	}
}

const (
	redirectRegistryBlob = 1
	corruptRegistryBlob  = 2
	unavailableOnce      = 3
)

type registryRelay struct {
	origin, foreign                       *httptest.Server
	mode, redirects, corruptions          atomic.Int32
	foreignRequests, foreignAuthorization atomic.Int32
	basicPulls                            atomic.Int32
}

func (relay *registryRelay) address() (host, port string, endpoint netip.AddrPort) {
	endpoint = must(netip.ParseAddrPort(strings.TrimPrefix(relay.origin.URL, "https://")))
	return "example.com", strconv.FormatUint(uint64(endpoint.Port()), 10), endpoint
}

func redirectingRegistry(t *testing.T, fixture testkit.TLSRegistryFixture, basic ...string) *registryRelay {
	t.Helper()
	relay := &registryRelay{}
	relay.foreign = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relay.foreignRequests.Add(1)
		if r.Header.Get("Authorization") != "" {
			relay.foreignAuthorization.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(relay.foreign.Close)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(fixture.CA) {
		t.Fatal("invalid registry fixture CA")
	}
	proxy := httputil.NewSingleHostReverseProxy(must(url.Parse("https://" + fixture.Host)))
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	proxy.Transport = transport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		w.WriteHeader(http.StatusBadGateway)
	}
	proxy.ModifyResponse = func(response *http.Response) error {
		if strings.Contains(response.Request.URL.Path, "/manifests/") && relay.mode.CompareAndSwap(unavailableOnce, 0) {
			response.StatusCode, response.Status = http.StatusServiceUnavailable, "503 Service Unavailable"
		}
		if response.StatusCode != http.StatusOK || !strings.Contains(response.Request.URL.Path, "/blobs/") {
			return nil
		}
		switch relay.mode.Load() {
		case redirectRegistryBlob:
			if err := response.Body.Close(); err != nil {
				return err
			}
			response.StatusCode, response.Status = http.StatusTemporaryRedirect, "307 Temporary Redirect"
			response.Body, response.ContentLength = http.NoBody, 0
			response.Header.Set("Content-Length", "0")
			response.Header.Set("Location", relay.foreign.URL+"/blobs/fixture")
			relay.redirects.Add(1)
		case corruptRegistryBlob:
			body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
			if err := errors.Join(err, response.Body.Close()); err != nil {
				return err
			}
			if len(body) == 0 {
				return errors.New("empty registry blob fixture")
			}
			body[0] ^= 1
			response.Body = io.NopCloser(bytes.NewReader(body))
			relay.corruptions.Add(1)
		}
		return nil
	}
	var handler http.Handler = proxy
	if len(basic) != 0 {
		handler = relay.basicRegistryProxy(proxy, basic[0], fixture.PullToken)
	}
	relay.origin = httptest.NewTLSServer(handler)
	t.Cleanup(relay.origin.Close)
	return relay
}

// Require Basic on the real agent-to-registry connection. The backing registry
// still checks its own repository-scoped pull token.
func (relay *registryRelay) basicRegistryProxy(proxy http.Handler, credential, pullToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user+":"+password != credential {
			w.Header().Set("WWW-Authenticate", `Basic realm="private pull fixture"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		relay.basicPulls.Add(1)
		r.Header.Set("Authorization", "Bearer "+pullToken)
		proxy.ServeHTTP(w, r)
	})
}

func privateDockerWork(t *testing.T, target work.TargetRef, repository string, digest work.Digest) runtime.VerifiedEnvelope {
	t.Helper()
	ref := work.ResourceRef{ID: work.ID{30}, Generation: 1, Fence: 1}
	version := work.ID{40}
	image := must(workcodec.PullImageDigest(repository, digest, version))
	action := must(runtime.NewDockerAction(runtime.ResolvedPlacement{Docker: &runtime.DockerPlacement{
		InstallationID: work.ID{1}, OrganizationID: work.ID{2}, EnvironmentID: work.ID{3}, Operation: runtime.DockerEnsure,
		Repository: repository, Port: 8080, Replicas: 1, Pull: runtime.DockerImagePull{Version: version, ImageReference: image, Project: work.ID{4}, Trust: 1, Enrollment: 1},
	}, Resource: ref, Target: target, ApplicationID: work.ID{5}, RevisionID: work.ID{6}, ImageDigest: digest}))
	return must(runtime.BindVerifiedEnvelope(work.WorkKey{InstallationID: work.ID{1}, OrganizationID: work.ID{2},
		OperationID: work.ID{7}, Step: 1, TargetID: target.TargetID}, target, action, work.Digest{1}))
}

func publishPrivateFixture(t *testing.T, ctx context.Context, engine *client.Client, repository, credentials string, source work.Digest) work.Digest {
	t.Helper()
	tag := repository + ":fixture"
	must(engine.ImageTag(ctx, client.ImageTagOptions{Source: fixtureRepo + "@sha256:" + source.String(), Target: tag}))
	host, _, _ := strings.Cut(repository, "/")
	auth := must(json.Marshal(registry.AuthConfig{ServerAddress: "https://" + host, RegistryToken: credentials}))
	defer clear(auth)
	deadline := time.Now().Add(20 * time.Second)
	for {
		pushed, err := engine.ImagePush(ctx, tag, client.ImagePushOptions{RegistryAuth: base64.URLEncoding.EncodeToString(auth)})
		if err == nil {
			err = pushed.Wait(ctx)
		}
		if err == nil {
			break
		}
		if time.Now().After(deadline) || errors.Is(err, context.Canceled) {
			t.Fatal("authenticated TLS registry did not receive the fixture image")
		}
		time.Sleep(150 * time.Millisecond)
	}
	image := must(engine.ImageInspect(ctx, tag))
	for _, ref := range image.RepoDigests {
		prefix := repository + "@sha256:"
		if !strings.HasPrefix(ref, prefix) {
			continue
		}
		_, err := engine.ImageRemove(ctx, tag, client.ImageRemoveOptions{})
		check(t, err)
		_, err = engine.ImageRemove(ctx, ref, client.ImageRemoveOptions{})
		if err != nil && !errdefs.IsNotFound(err) {
			check(t, err)
		}
		digest := work.Digest(must(hex.DecodeString(strings.TrimPrefix(ref, prefix))))
		return digest
	}
	t.Fatal("registry push did not produce a repository digest")
	return work.Digest{}
}
