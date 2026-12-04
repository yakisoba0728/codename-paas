//go:build integration

package docker_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client"
)

func TestDockerPrivateImagePull(t *testing.T) {
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "privatepull"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	selected := nodes[0]
	host, password := labs[0].TLSRegistry(t, ctx)
	repository := host + "/fixture/private"
	digest := publishPrivateFixture(t, ctx, selected.engine, repository, password, loadFixture(t, ctx, nodes, labs[0].ImageID))
	ref := repository + "@sha256:" + digest.String()
	env := privateDockerWork(t, selected.target, repository, digest)
	executor := selected.executor.(interface {
		ApplyWithRegistryCredential(context.Context, runtime.VerifiedEnvelope, secretvalue.Value) (runtime.Receipt, error)
	})
	assertEmpty := func() {
		t.Helper()
		if _, err := selected.engine.ImageInspect(ctx, ref); !errdefs.IsNotFound(err) {
			t.Fatal("the private manifest was not confirmed absent from the node's image store")
		}
		instances := must(selected.engine.ContainerList(ctx, client.ContainerListOptions{All: true,
			Filters: client.Filters{}.Add("label", "codename.example/installation")}))
		if len(instances.Items) != 0 {
			t.Fatal("the node started a workload after the registry denied the pull")
		}
	}
	if receipt, err := selected.executor.Apply(ctx, env); err == nil || receipt.Code != string(errcode.RUN002) {
		t.Fatal("the node accepted private image work without credential delivery")
	}
	anonymous, err := selected.engine.ImagePull(ctx, ref, client.ImagePullOptions{})
	if err == nil {
		err = anonymous.Wait(ctx)
	}
	if err == nil {
		t.Fatal("the real registry allowed anonymous pulls")
	}
	assertEmpty()
	wrong := secretvalue.New([]byte("fixture:incorrect"))
	defer wrong.Destroy()
	if receipt, err := executor.ApplyWithRegistryCredential(ctx, env, wrong); err == nil || receipt.Code != string(errcode.RUN002) {
		t.Fatal("the node accepted a pull with a credential the real registry denied")
	}
	assertEmpty()

	valid := secretvalue.New([]byte(password))
	defer valid.Destroy()
	observed, err := executor.ApplyWithRegistryCredential(ctx, env, valid)
	check(t, err)
	if observed.Outcome != runtime.OutcomeObserved {
		t.Fatal("the node did not complete the approved digest pull")
	}
	image := must(selected.engine.ImageInspect(ctx, ref))
	if image.ID == "" {
		t.Fatal("the real engine has no image for the exact approved digest")
	}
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
	user, password, _ := strings.Cut(credentials, ":")
	auth := must(json.Marshal(registry.AuthConfig{Username: user, Password: password}))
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
