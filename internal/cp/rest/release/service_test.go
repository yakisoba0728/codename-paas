package release

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestReleaseCursorPreservesSignedMicrosecondEncoding(t *testing.T) {
	service := Service{cursorKey: work.Digest{1}}
	actor, err := model.NewSubject(model.SubjectID{2}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, model.ScopeRef{
		InstallationID: work.ID{3}, OrganizationID: work.ID{4}, ProjectID: work.ID{5}, EnvironmentID: work.ID{6},
	})
	if err != nil {
		t.Fatal(err)
	}
	action := model.Action("listRelease")
	id := work.ID{7}
	before := time.UnixMicro(-1).UTC()
	query := ports.ReleaseQuery{Scope: scope, Application: work.ID{8}, AsOf: time.UnixMicro(5).UTC()}

	legacy := append([]byte{0, 0, 0, 0, 0, 0, 0, 5, 255, 255, 255, 255, 255, 255, 255, 255}, id[:]...)
	legacy = append(legacy, service.cursorMAC(action, query, legacy)...)
	token := base64.RawURLEncoding.EncodeToString(legacy)
	if got := service.encodeCursor(action, query, id, before); *got != token {
		t.Fatal("cursor bytes changed")
	}

	next := query
	next.AsOf = next.AsOf.Add(time.Second)
	if err := service.decodeCursor(action, &next, token); err != nil {
		t.Fatal(err)
	}
	if !next.AsOf.Equal(query.AsOf) || !next.BeforeTime.Equal(before) || next.Before != id {
		t.Fatalf("decoded cursor asOf=%v before=%v id=%v", next.AsOf, next.BeforeTime, next.Before)
	}
}
