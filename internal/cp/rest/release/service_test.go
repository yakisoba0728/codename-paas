package release

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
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
	token := legacyReleaseCursor(service, action, query, legacy)
	if got := service.encodeCursor(action, query, id, before); *got != token {
		t.Fatal("cursor bytes changed")
	}

	next := query
	next.AsOf = next.AsOf.Add(time.Second)
	if err := service.decodeCursor(action, &next, token); !errors.Is(err, errcode.REQ001) {
		t.Fatalf("pre-epoch cursor error = %v, want %v", err, errcode.REQ001)
	}
	if !next.AsOf.Equal(query.AsOf.Add(time.Second)) || !next.BeforeTime.IsZero() || next.Before != (work.ID{}) {
		t.Fatalf("invalid cursor changed query: %+v", next)
	}
}

func legacyReleaseCursor(service Service, action model.Action, query ports.ReleaseQuery, legacy []byte) string {
	mac := hmac.New(sha256.New, service.cursorKey[:])
	_, _ = mac.Write([]byte("codename/release-history/v1/" + action))
	ref := query.Scope.Ref()
	for _, value := range []work.ID{ref.InstallationID, ref.OrganizationID, ref.ProjectID, ref.EnvironmentID,
		query.Application, work.ID(query.Scope.Subject().ID())} {
		_, _ = mac.Write(value[:])
	}
	_, _ = mac.Write([]byte{byte(query.Scope.Subject().Kind())})
	_, _ = mac.Write(legacy)
	legacy = append(legacy, mac.Sum(nil)...)
	return base64.RawURLEncoding.EncodeToString(legacy)
}
