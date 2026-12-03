package observability_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	obs "github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

type committedHistory []obs.Item

func (h committedHistory) Bounds(context.Context, obs.Filter) (obs.Bounds, error) {
	return obs.Bounds{Head: uint64(len(h))}, nil
}

func (h committedHistory) Next(_ context.Context, _ obs.Filter, after, through uint64) (obs.Item, error) {
	if after >= uint64(len(h)) || after >= through {
		return obs.Item{}, io.EOF
	}
	return h[after], nil
}

type policy struct{}

func (policy) Authorize(context.Context, model.TenantScope, work.ID, obs.Permission, obs.Target) error {
	return nil
}

func TestOperationStreamRecordsMatchOpenAPI(t *testing.T) {
	at := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	target := obs.Target{Scope: scope, Application: work.ID{5}, Operation: work.ID{6}, Service: "backend"}
	history := fixture(t, target, at)
	author, err := model.NewSubject(model.SubjectID{7}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := model.NewTenantScope(author, work.ScopeEnvironment, scope)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := obs.NewService(history, policy{}, testkit.NewClock(at.Add(time.Second)), [32]byte{1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := svc.Open(t.Context(), obs.Request{Tenant: tenant, AccessID: work.ID{8}, Target: target, IncludeLogs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertContractStream(t, stream)
}

func fixture(t *testing.T, target obs.Target, at time.Time) committedHistory {
	t.Helper()
	records := obs.Records{Redactor: redact.New("fixture-canary")}
	step := uint32(4)
	progress, err := records.Progress(1, target, at, model.OperationVerify, &step)
	if err != nil {
		t.Fatal(err)
	}
	log, err := records.Log(2, target, at, obs.BuildLog, "Authorization: Bearer fixture-canary", false)
	if err != nil {
		t.Fatal(err)
	}
	gap, err := records.Gap(3, target, at, obs.SpoolGap)
	if err != nil {
		t.Fatal(err)
	}
	return committedHistory{progress, log, gap}
}

func assertContractStream(t *testing.T, stream *obs.Stream) {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	op := doc.Paths.Value("/api/v1/operations/{operationId}/stream").Get
	media := op.Responses.Value("200").Value.Content[obs.NDJSONContentType]
	ref, ok := media.Extensions["x-codename-record-schema"].(map[string]any)
	if !ok || ref["$ref"] != "#/components/schemas/StreamRecord" {
		t.Fatalf("missing stream contract: %v", ref)
	}
	kinds := []string{"progress", "log", "gap", "end"}
	err = stream.WriteNDJSON(t.Context(), func(_ context.Context, line []byte) error {
		if len(kinds) == 0 || !bytes.HasSuffix(line, []byte{'\n'}) || bytes.Contains(line, []byte("fixture-canary")) {
			t.Fatalf("unexpected or unsanitized stream record: %s", line)
		}
		var value map[string]any
		if err := json.Unmarshal(line, &value); err != nil {
			return err
		}
		if value["kind"] != kinds[0] {
			t.Fatalf("record = %v, expected %s", value["kind"], kinds[0])
		}
		kinds = kinds[1:]
		return doc.ValidateSchemaJSON(doc.Components.Schemas["StreamRecord"].Value, value, openapi3.EnableJSONSchema2020())
	})
	if err != nil || len(kinds) != 0 {
		t.Fatalf("stream error = %v, remaining records = %v", err, kinds)
	}
}
