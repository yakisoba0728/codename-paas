package identity

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestPATTokenIntentTTLBoundaries(t *testing.T) {
	const defaultTTL = 30 * 24 * time.Hour
	const maxTTL = 90 * 24 * time.Hour
	spec := TokenSpec{Kind: TokenPAT, Scope: model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}},
		Permissions: []string{"operations:read"}}
	baseline, err := TokenIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ttl  time.Duration
		want error
	}{
		{"under minimum", time.Minute - time.Second, errcode.REQ006},
		{"minimum", time.Minute, nil},
		{"default", defaultTTL, nil},
		{"maximum", maxTTL, nil},
		{"over maximum", maxTTL + time.Second, errcode.REQ006},
		{"subsecond", time.Minute + time.Millisecond, errcode.REQ006},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := spec
			spec.TTL = tc.ttl
			intent, err := TokenIntent(spec)
			if !errors.Is(err, tc.want) {
				t.Fatalf("TTL %s: %v, want %v", tc.ttl, err, tc.want)
			}
			if err == nil && (intent.Digest == baseline.Digest) != (tc.ttl == defaultTTL) {
				t.Fatalf("TTL %s bound the wrong intent digest", tc.ttl)
			}
		})
	}
}

func TestAIAllowlistCanonicalizationPreservesCallerInput(t *testing.T) {
	first := netip.MustParsePrefix("198.51.100.37/24")
	next := netip.MustParsePrefix("192.0.2.1/24")
	ips := []netip.Prefix{first, next, first}
	spec := TokenSpec{Kind: TokenAI, Scope: model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}},
		Permissions: []string{"operations:read"}, IPs: ips}
	normalized, err := normalizeToken(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ips, []netip.Prefix{first, next, first}) ||
		!slices.Equal(normalized.IPs, []netip.Prefix{next.Masked(), first.Masked()}) {
		t.Fatalf("allowlist = %v, source = %v", normalized.IPs, ips)
	}
	for _, tc := range []struct {
		peer string
		want bool
	}{
		{"192.0.2.0", true},
		{"::ffff:198.51.100.255", true},
		{"192.0.3.0", false},
		{"2001:db8::1", false},
	} {
		if got := allowedIP(normalized.IPs, netip.MustParseAddr(tc.peer)); got != tc.want {
			t.Errorf("allowlist admits %q = %t, want %t", tc.peer, got, tc.want)
		}
	}
}

func TestConfirmationMatchesAllAuthorizationBindings(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	for _, tc := range []struct {
		name   string
		change func(*TokenRecord, *model.ChangePlan, *work.Generation, *int)
		want   bool
	}{
		{"at maximum changes", func(*TokenRecord, *model.ChangePlan, *work.Generation, *int) {}, true},
		{"zero changes", func(_ *TokenRecord, _ *model.ChangePlan, _ *work.Generation, n *int) { *n = 0 }, false},
		{"over maximum", func(_ *TokenRecord, _ *model.ChangePlan, _ *work.Generation, n *int) { *n = 2 }, false},
		{"wrong purpose", func(token *TokenRecord, _ *model.ChangePlan, _ *work.Generation, _ *int) { token.Kind = TokenAI }, false},
		{"wrong scope", func(_ *TokenRecord, plan *model.ChangePlan, _ *work.Generation, _ *int) {
			plan.Scope.EnvironmentID = work.ID{5}
		}, false},
		{"stale policy", func(_ *TokenRecord, _ *model.ChangePlan, gen *work.Generation, _ *int) { *gen = 2 }, false},
		{"different risk", func(token *TokenRecord, _ *model.ChangePlan, _ *work.Generation, _ *int) {
			token.Risk = model.RiskChange
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := TokenRecord{TokenSpec: TokenSpec{Kind: TokenConfirmation, Scope: scope, Risk: model.RiskSensitive, MaxChanges: 1}, PolicyGeneration: 1}
			plan := model.ChangePlan{Scope: scope, Risk: model.RiskSensitive}
			generation, changes := work.Generation(1), 1
			tc.change(&token, &plan, &generation, &changes)
			if got := matchesConfirmation(token, plan, generation, changes); got != tc.want {
				t.Fatalf("matchesConfirmation = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestDestructiveConfirmationRequiresExactPlanAndDigest(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	spec := TokenSpec{Kind: TokenConfirmation, Scope: scope, Risk: model.RiskDestructive, PlanID: model.PlanID{5}, PlanDigest: work.Digest{6}}
	intent, err := TokenIntent(spec)
	if err != nil || intent.Resource.Scope != scope || intent.Resource.Resource.ID != work.ID(spec.PlanID) {
		t.Fatalf("destructive confirmation intent = %+v, error = %v", intent, err)
	}
	token := TokenRecord{TokenSpec: spec, PolicyGeneration: 1}
	for _, tc := range []struct {
		name   string
		id     model.PlanID
		digest work.Digest
		want   bool
	}{
		{"exact plan reference", spec.PlanID, spec.PlanDigest, true},
		{"different plan", model.PlanID{7}, spec.PlanDigest, false},
		{"different digest", spec.PlanID, work.Digest{7}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := model.ChangePlan{ID: tc.id, Digest: tc.digest, Scope: scope, Risk: model.RiskDestructive}
			if got := matchesConfirmation(token, plan, 1, 1); got != tc.want {
				t.Fatalf("confirmation matches = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestTokenPermissionLimitBoundsRawListsBeforeDeduplication(t *testing.T) {
	spec := TokenSpec{Kind: TokenPAT, Scope: model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}}
	for _, tc := range []struct {
		count int
		want  error
	}{
		{0, errcode.REQ006},
		{32, nil},
		{33, errcode.REQ006},
	} {
		spec.Permissions = slices.Repeat([]string{"operations:read"}, tc.count)
		normalized, err := normalizeToken(spec)
		if !errors.Is(err, tc.want) {
			t.Errorf("permissions count %d: error = %v, want %v", tc.count, err, tc.want)
		}
		if err == nil && !slices.Equal(normalized.Permissions, []string{"operations:read"}) {
			t.Errorf("permissions count %d: got %v after normalization", tc.count, normalized.Permissions)
		}
	}
}
