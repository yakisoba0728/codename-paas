package pagination

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestCursorTokenAuthenticatesPositionAndQueryBinding(t *testing.T) {
	ref := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	binding := Binding{Key: work.Digest{5}, Domain: "fixture/list", Scope: cursorScope(t, ref, 6, model.SubjectHuman), Filter: work.ID{7}}
	position := []byte{8, 9, 10}
	token := *binding.Encode(position)
	got, ok := binding.Decode(token, len(position))
	if !ok || !bytes.Equal(got, position) {
		t.Fatalf("cursor position = %x, accepted = %t", got, ok)
	}
	tests := []struct {
		name   string
		change func(*Binding)
	}{
		{"endpoint", func(b *Binding) { b.Domain += "/other" }},
		{"key", func(b *Binding) { b.Key[0]++ }},
		{"filter", func(b *Binding) { b.Filter[0]++ }},
		{"subject", func(b *Binding) { b.Scope = cursorScope(t, ref, 9, model.SubjectHuman) }},
		{"subject kind", func(b *Binding) { b.Scope = cursorScope(t, ref, 6, model.SubjectAutomation) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			other := binding
			tc.change(&other)
			assertInvalidToken(t, other, token, len(position))
		})
	}
	for i := range 4 {
		other := binding
		changed := ref
		field := []*work.ID{&changed.InstallationID, &changed.OrganizationID, &changed.ProjectID, &changed.EnvironmentID}[i]
		field[0]++
		other.Scope = cursorScope(t, changed, 6, model.SubjectHuman)
		assertInvalidToken(t, other, token, len(position))
	}
}

func TestCursorTokenRejectsMalformedAndTamperedPosition(t *testing.T) {
	binding := Binding{Key: work.Digest{1}, Domain: "fixture/list"}
	position := []byte{1}
	token := *binding.Encode(position)
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	data[0]++
	for _, invalid := range []string{token + "=", token + "!", "!!", token[:len(token)-1], base64.RawURLEncoding.EncodeToString(data)} {
		assertInvalidToken(t, binding, invalid, len(position))
	}
	assertInvalidToken(t, binding, token, len(position)+1)
}

func cursorScope(t *testing.T, ref model.ScopeRef, id byte, kind model.SubjectKind) ports.TenantScope {
	t.Helper()
	subject, err := model.NewSubject(ports.SubjectID{id}, kind)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(subject, work.ScopeEnvironment, ref)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func assertInvalidToken(t *testing.T, binding Binding, token string, size int) {
	t.Helper()
	if result, ok := binding.Decode(token, size); ok || result != nil {
		t.Fatalf("invalid cursor accepted: %x", result)
	}
}
