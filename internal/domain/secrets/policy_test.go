package secrets

import "testing"

func TestPurposeAndDeliveryMode(t *testing.T) {
	if !ValidPurpose("runtime") || !ValidPurpose("tailnet-join") || ValidPurpose("unknown") || ValidPurpose("") {
		t.Fatal("unexpected purpose policy")
	}
	for _, test := range []struct {
		key      string
		mode     Mode
		fileOnly bool
		want     Mode
	}{
		{"TOKEN", "", false, Compat},
		{"TOKEN", "", true, File},
		{"TOKEN", File, false, File},
		{"TOKEN", Compat, false, Compat},
		{"TOKEN", Compat, true, ""},
		{"TOKEN", "unknown", false, ""},
		{"../TOKEN", File, false, ""},
	} {
		got, err := DeliveryMode(test.key, test.mode, test.fileOnly)
		if got != test.want || (err != nil) != (test.want == "") {
			t.Errorf("unexpected delivery policy for %+v", test)
		}
	}
}
