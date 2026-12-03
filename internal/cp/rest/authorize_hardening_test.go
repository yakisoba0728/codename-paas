package rest

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestBearerRequiresOneUnambiguousAuthorizationValue(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"missing", nil, ""},
		{"duplicate", []string{"Bearer fixture", "Bearer fixture"}, ""},
		{"coalesced", []string{"Bearer fixture,Bearer other"}, ""},
		{"wrong scheme", []string{"Basic fixture"}, ""},
		{"no delimiter", []string{"Bearer"}, ""},
		{"empty token", []string{"Bearer "}, ""},
		{"contains space", []string{"Bearer fixture other"}, ""},
		{"contains tab", []string{"Bearer fixture\tother"}, ""},
		{"case insensitive scheme", []string{"bEaReR fixture"}, "fixture"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := bearer(http.Header{"Authorization": tc.values})
			defer token.Destroy()
			if tc.want == "" {
				if !errors.Is(err, errcode.AUTH001) {
					t.Fatalf("parse error = %v, want %v", err, errcode.AUTH001)
				}
				return
			}
			value, err := revealOnce(token)
			if err != nil || value != tc.want {
				t.Fatalf("bearer value = %q, error = %v", value, err)
			}
		})
	}
}

func TestFallbackAuthorizerHidesDeniedResourcesAndRequiresHuman(t *testing.T) {
	human, err := model.NewSubject(ports.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	automation, err := model.NewSubject(ports.SubjectID{2}, model.SubjectAutomation)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		given ports.Principal
		cause error
		want  error
	}{
		{"permitted human", human, nil, nil},
		{"missing principal", ports.Principal{}, nil, errcode.AUTH001},
		{"automation principal", automation, nil, errcode.AUTH001},
		{"denied", human, errcode.AUTH002, errcode.RES001},
		{"service error", human, errcode.PLATFORM001, errcode.PLATFORM001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &strictServer{deps: Dependencies{Authorize: func(context.Context, Authorization) (ports.Principal, error) {
				return tc.given, tc.cause
			}}}
			_, principal, err := s.authorizePrincipal(t.Context(), Authorization{})
			if !errors.Is(err, tc.want) || principal.Valid() != (tc.want == nil) {
				t.Fatalf("principal valid = %t, error = %v, want %v", principal.Valid(), err, tc.want)
			}
		})
	}
}
