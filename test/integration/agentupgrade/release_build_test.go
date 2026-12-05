//go:build integration

package agentupgrade

import "testing"

// TestReleaseBuildFromCandidate is the stale bundle case of the journey: a release build whose SOURCE_COMMIT is not the
// candidate the RC ledger names is refused, the candidate's own build is accepted, and without a named candidate (a
// local run outside the ledger) the build is used as given.
func TestReleaseBuildFromCandidate(t *testing.T) {
	head, older := "0401e034aa6c5b1e9f6d2c4a8b7e3f1d2c5a6b7e", "c2cb0a49bb7d6c2f0e7d3c5b9c8f4e2d3c6b7a8f"
	build := releaseBuild{dir: "candidate", source: head}
	if err := build.builtFrom(head); err != nil {
		t.Fatalf("control: the candidate's own release build was refused: %v", err)
	}
	if err := (releaseBuild{dir: "stale", source: older}).builtFrom(head); err == nil {
		t.Fatal("a release build of an earlier commit was accepted as the candidate's")
	}
	if err := build.builtFrom(""); err != nil {
		t.Fatalf("a local run without a named candidate refused the build: %v", err)
	}
}
