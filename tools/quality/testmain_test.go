package main

import "testing"

func TestTestMainExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"missingRun", "", false},
		{"discardedStatus", "m.Run(); os.Exit(0)", false},
		{"unrelatedExit", "exit(m.Run())", false},
		{"forwardedStatus", "os.Exit(m.Run())", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := []byte("package fixture\nimport (\"testing\"; \"os\")\nfunc TestMain(m *testing.M) {" + tc.body + "}\n")
			if got := inspect("fixture_test.go", source, true); got != tc.want {
				t.Fatalf("inspect() = %v, want %v", got, tc.want)
			}
		})
	}
}
