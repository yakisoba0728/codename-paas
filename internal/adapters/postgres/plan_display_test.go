package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/model"
)

// TestApplyFreshMFA shows the fresh MFA that applying a stored plan asks its human author for: by the action's rule,
// by irreversibility, by the deployment evidence rule, and by the stored input of an environment creation.
func TestApplyFreshMFA(t *testing.T) {
	for _, tc := range []struct {
		action       model.Action
		irreversible bool
		input        string
		want         bool
	}{
		{"planEnvironmentCreate", false, `{"name":"live","baseGeneration":0,"protected":false}`, true},
		{"planEnvironmentCreate", false, `{"name":"live","baseGeneration":0,"protected":true}`, false},
		{"planEnvironmentCreate", false, `{"name":"live","baseGeneration":0}`, false},
		{"planEnvironmentCreate", false, `{"name":"Live","baseGeneration":0,"protected":false}`, false},
		{"planProjectCreate", false, `{"name":"binding","baseGeneration":0,"protected":false}`, false},
		{"planEnvironmentAIPolicy", false, `{"aiPolicy":{"protected":true}}`, true},
		{"planResolveHeldOperation", false, `{}`, true},
		{"planSecretSet", false, `{}`, true},
		{"planAppDelete", true, `{"baseGeneration":1}`, true},
		{"planAppDelete", false, `{"baseGeneration":1}`, false},
		{"planSpecApply", false, `{"documents":[]}`, false},
	} {
		if got := applyFreshMFA(model.ChangePlan{Action: tc.action, Irreversible: tc.irreversible}, []byte(tc.input)); got != tc.want {
			t.Errorf("%s irreversible=%t input %s: fresh MFA %t, want %t", tc.action, tc.irreversible, tc.input, got, tc.want)
		}
	}
}
