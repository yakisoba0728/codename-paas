package plans

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestSpecificationComparisonPreservesMeaningAndRejectsAmbiguity(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		equal               bool
		want                error
	}{
		{"reordered object", `{"b":2,"a":1}`, `{"a":1,"b":2}`, true, nil},
		{"changed value", `{"a":1}`, `{"a":2}`, false, nil},
		{"duplicate in saved specification", `{"a":1,"a":2}`, `{"a":2}`, false, errcode.REQ006},
		{"duplicate in proposed specification", `{"a":1}`, `{"a":1,"a":2}`, false, errcode.REQ006},
	} {
		t.Run(tc.name, func(t *testing.T) {
			equal, err := EqualSpecification(json.RawMessage(tc.before), json.RawMessage(tc.after))
			if equal != tc.equal || !errors.Is(err, tc.want) {
				t.Fatalf("specification comparison = %t, %v; want %t, %v", equal, err, tc.equal, tc.want)
			}
		})
	}
}

func TestSpecificationDocumentKeyUsesSecretReferenceKey(t *testing.T) {
	for _, tc := range []struct {
		kind, json, want string
	}{
		{"SecretRef", `{"key":"DATABASE_URL"}`, "SecretRef/DATABASE_URL"},
		{"SecretRef", `{"key":""}`, "SecretRef/fixture"},
		{"SecretRef", `{"key":42}`, "SecretRef/fixture"},
		{"Service", `{"key":"DATABASE_URL"}`, "Service/fixture"},
	} {
		doc := SpecificationDocument{Kind: tc.kind, Name: "fixture", Spec: json.RawMessage(tc.json)}
		if got := doc.Key(); got != tc.want {
			t.Errorf("document key = %q, want %q", got, tc.want)
		}
	}
}
