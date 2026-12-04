//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/moby/moby/client"
	"google.golang.org/protobuf/reflect/protoreflect"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
)

// commandWords name a field that holds a process command line or its options.
var commandWords = []string{"args", "arguments", "argv", "buildArgs", "build_args", "cmd", "command", "entrypoint",
	"entryPoint", "shell"}

// commandUnexposed is the (다) evidence of the CT-POL-01 cells whose advisory turns managed input into a host command or
// its options (SEC-REQ-001): v0.1 has no surface that carries such input to a process command line.
//
//   - Published catalog: a command exists only in the v0.3 release contract (ReleaseCommandSpec.command) and build
//     arguments only as DockerfileBuild.args, whose values the builder passes as the single element
//     `--opt=build-arg:KEY=VALUE` (internal/adapters/buildkit/options.go:58). A workload service declares no command,
//     arguments or entrypoint and no other field.
//   - Capability: the v0.1 server refuses a declaration that carries the release command
//     (invalidApplicationDeclaration, internal/cp/rest/specs.go:166) before anything is signed; the case's runner
//     requires no change after the refusal.
//   - Signed work catalog: no field of the signed envelope holds a command, arguments or entrypoint; the build arguments
//     of RunBuild are the only such name.
//   - Runtime: the deployed workload containers run the entrypoint and command of their image.
func commandUnexposed(t *testing.T, own *deployTenant, secret string) {
	t.Helper()
	spec, err := server.GetSpec()
	require(t, err)
	published := schemaFields(spec, commandWords)
	if want := []string{"DockerfileBuild.args", "ReleaseCommandSpec.command"}; !slices.Equal(published, want) {
		t.Errorf("the published catalog declares command fields %v, want %v", published, want)
	}
	service := spec.Components.Schemas["ApplicationService"]
	if service == nil || service.Value == nil {
		t.Fatal("the published catalog has no ApplicationService")
	}
	if extra := service.Value.AdditionalProperties.Has; extra == nil || *extra {
		t.Error("ApplicationService accepts fields it does not declare")
	}
	fields := slices.Sorted(maps.Keys(service.Value.Properties))
	t.Logf("catalog: command fields %v; ApplicationService fields %v, no others", published, fields)

	reply := denySpec(t, own, "declare a release command in v0.1", func(spec map[string]any) {
		spec["release"] = map[string]any{"command": []string{"sh", "-c", "PGPASSWORD=" + secret + " psql"}}
	})
	if !bytes.Contains(reply.body, []byte(`/spec/release"`)) {
		t.Fatalf("the release command was refused without naming /spec/release: %s", reply.body)
	}
	absentFromAgent(t, own.node, secret, reply)
	t.Log("capability: the v0.1 server refuses the release command (/spec/release) before signing")

	signed := messageFields((&agentv1.SignedEnvelope{}).ProtoReflect().Descriptor(), commandWords)
	if want := []string{"codename.agent.v1.RunBuild.build_args"}; !slices.Equal(signed, want) {
		t.Errorf("signed work declares command fields %v, want %v", signed, want)
	}
	t.Logf("signed work catalog: command fields %v", signed)

	workloadsRunTheirImage(t, own)
}

// schemaFields lists, as Component.field, the properties named by words in every component schema and the inline
// schemas it holds. A referenced schema is listed under its own component.
func schemaFields(spec *openapi3.T, words []string) []string {
	var found []string
	var walk func(component string, ref *openapi3.SchemaRef)
	walk = func(component string, ref *openapi3.SchemaRef) {
		if ref == nil || ref.Value == nil {
			return
		}
		value := ref.Value
		for name, property := range value.Properties {
			if slices.Contains(words, name) {
				found = append(found, component+"."+name)
			}
			if property.Ref == "" {
				walk(component, property)
			}
		}
		for _, inline := range slices.Concat(value.AllOf, value.OneOf, value.AnyOf, []*openapi3.SchemaRef{value.Items,
			value.AdditionalProperties.Schema}) {
			if inline != nil && inline.Ref == "" {
				walk(component, inline)
			}
		}
	}
	for name, schema := range spec.Components.Schemas {
		walk(name, schema)
	}
	slices.Sort(found)
	return slices.Compact(found)
}

// messageFields lists the fields named by words of a message and of every message it holds, by full name.
func messageFields(root protoreflect.MessageDescriptor, words []string) []string {
	var found []string
	seen := map[protoreflect.FullName]bool{}
	var walk func(protoreflect.MessageDescriptor)
	walk = func(message protoreflect.MessageDescriptor) {
		if seen[message.FullName()] {
			return
		}
		seen[message.FullName()] = true
		fields := message.Fields()
		for i := range fields.Len() {
			field := fields.Get(i)
			if slices.Contains(words, string(field.Name())) || slices.Contains(words, field.JSONName()) {
				found = append(found, string(field.FullName()))
			}
			if field.Message() != nil {
				walk(field.Message())
			}
		}
	}
	walk(root)
	slices.Sort(found)
	return found
}

// workloadsRunTheirImage requires every container of the own application on its node to run the entrypoint and
// command of its image.
func workloadsRunTheirImage(t *testing.T, own *deployTenant) {
	t.Helper()
	engine, err := own.node.daemon.NewClient()
	require(t, err)
	defer func() { require(t, engine.Close()) }()
	filters := make(client.Filters).Add("label", "codename.example/application="+own.application)
	listed, err := engine.ContainerList(t.Context(), client.ContainerListOptions{Filters: filters})
	require(t, err)
	if len(listed.Items) == 0 {
		t.Fatal("the own application has no running workload container")
	}
	for _, item := range listed.Items {
		inspected, err := engine.ContainerInspect(t.Context(), item.ID, client.ContainerInspectOptions{})
		require(t, err)
		image, err := engine.ImageInspect(t.Context(), inspected.Container.Image)
		require(t, err)
		run, built := inspected.Container.Config, image.Config
		if run == nil || built == nil {
			t.Fatalf("workload container %s lacks its or its image's configuration", item.ID)
		}
		if !slices.Equal(run.Entrypoint, built.Entrypoint) || !slices.Equal(run.Cmd, built.Cmd) {
			t.Errorf("workload container %s runs %q %q, its image %q %q", item.ID, run.Entrypoint, run.Cmd,
				built.Entrypoint, built.Cmd)
		}
		t.Logf("runtime: workload container %.12s runs its image's entrypoint %q and command %q", item.ID,
			built.Entrypoint, built.Cmd)
	}
}
