package deploy

import (
	"errors"
	"reflect"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestAnalyzeRisk(t *testing.T) {
	route := work.ID{1}
	private := Vector{Routes: map[work.ID]RouteVersion{route: {Generation: 1}}}
	public := Vector{Routes: map[work.ID]RouteVersion{route: {Generation: 2, Public: true}}}
	for _, tc := range []struct {
		name          string
		base, desired Vector
		step          Step
		want          model.Risk
		bad           bool
	}{
		{name: "resolve", step: Step{Stage: Resolve}, want: model.RiskSafe},
		{name: "build", step: Step{Stage: Build}, want: model.RiskChange},
		{name: "publish", step: Step{Stage: Publish}, want: model.RiskChange},
		{name: "prepare", step: Step{Stage: Prepare}, want: model.RiskChange},
		{name: "verify", step: Step{Stage: Verify}, want: model.RiskSafe},
		{name: "drain", step: Step{Stage: Drain}, want: model.RiskChange},
		{name: "release command", step: Step{Stage: ReleaseCommand}, want: model.RiskSensitive},
		{name: "irreversible", step: Step{Stage: Prepare, Irreversible: true}, want: model.RiskDestructive},
		{name: "data loss", step: Step{Stage: Drain, MayLoseData: true}, want: model.RiskDestructive},
		{name: "public route added", desired: public, step: Step{Stage: Shift}, want: model.RiskSensitive},
		{name: "public route removed", base: public, step: Step{Stage: Shift}, want: model.RiskSensitive},
		{name: "private becomes public", base: private, desired: public, step: Step{Stage: Shift}, want: model.RiskSensitive},
		{name: "public becomes private", base: public, desired: private, step: Step{Stage: Shift}, want: model.RiskSensitive},
		{name: "public route unchanged", base: public, desired: public, step: Step{Stage: Shift}, want: model.RiskChange},
		{name: "private route", desired: private, step: Step{Stage: Shift}, want: model.RiskChange},
		{name: "runtime exposure", step: Step{Stage: Prepare, ChangesPublicExposure: true}, want: model.RiskSensitive},
		{name: "highest impact wins", desired: public, step: Step{Stage: Shift, MayLoseData: true}, want: model.RiskDestructive},
		{name: "unknown stage", step: Step{Stage: "low-risk"}, bad: true},
		{name: "missing routing step", desired: public, step: Step{Stage: ReleaseCommand}, bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.step.EffectDigest = work.Digest{1}
			review, err := Analyze(tc.base, tc.desired, []Step{tc.step, {Stage: Verify, EffectDigest: work.Digest{2}}})
			if tc.bad {
				if !errors.Is(err, errcode.REQ006) {
					t.Fatalf("expected REQ006, got %v", err)
				}
				return
			}
			if err != nil || review.Steps[0].Risk != tc.want {
				t.Fatalf("step risk = %+v, error = %v", review.Steps, err)
			}
			want := tc.want
			if want == model.RiskSafe {
				want = model.RiskChange
			}
			if review.Risk != want || review.Irreversible != tc.step.Irreversible {
				t.Fatalf("review risk/irreversibility = %s/%t", review.Risk, review.Irreversible)
			}
		})
	}
}

func TestReviewFingerprintCoversVectorsAndSteps(t *testing.T) {
	first, second, third := work.ID{1}, work.ID{2}, work.ID{3}
	base := Vector{
		Source: 1, Image: work.Digest{1}, Config: 1,
		Secrets: map[work.ID]work.Generation{second: 1, first: 1},
		Routes:  map[work.ID]RouteVersion{first: {Generation: 1}},
	}
	desired := Vector{
		Source: 2, Image: work.Digest{2}, Config: 2,
		Secrets: map[work.ID]work.Generation{first: 2, third: 1},
		Routes:  map[work.ID]RouteVersion{second: {Generation: 1}},
	}
	steps := []Step{{Stage: Prepare, EffectDigest: work.Digest{3}}, {Stage: Shift, EffectDigest: work.Digest{4}}}
	review, err := Analyze(base, desired, steps)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{Component: Source, Kind: Replaced}, {Component: Image, Kind: Replaced}, {Component: Config, Kind: Replaced},
		{Component: Secret, Reference: first, Kind: Replaced}, {Component: Secret, Reference: second, Kind: Removed}, {Component: Secret, Reference: third, Kind: Added},
		{Component: Route, Reference: first, Kind: Removed}, {Component: Route, Reference: second, Kind: Added},
	}
	if !reflect.DeepEqual(review.Changes, want) {
		t.Fatalf("changes = %+v, want %+v", review.Changes, want)
	}
	original, err := review.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"base source", func() { base.Source++ }},
		{"desired image", func() { desired.Image[0]++ }},
		{"base config", func() { base.Config++ }},
		{"desired secret", func() { desired.Secrets[third]++ }},
		{"base route", func() { base.Routes[first] = RouteVersion{Generation: 5} }},
		{"effect digest", func() { steps[0].EffectDigest[0]++ }},
		{"step order", func() { steps[0], steps[1] = steps[1], steps[0] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change()
			changed, err := Analyze(base, desired, steps)
			if err != nil {
				t.Fatal(err)
			}
			fingerprint, err := changed.Digest()
			if err != nil || fingerprint == original {
				t.Fatalf("fingerprint = %x, error = %v", fingerprint, err)
			}
			original = fingerprint
		})
	}
	if review.Base.Source != 1 || review.Base.Routes[first].Generation != 1 || review.Desired.Secrets[third] != 1 ||
		review.Steps[0].EffectDigest != (work.Digest{3}) {
		t.Fatal("the review retained the caller's mutable snapshot")
	}
}
