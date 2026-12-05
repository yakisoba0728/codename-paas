//go:build integration

package agentupgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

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

// TestReleaseBuildSignedSource binds SOURCE_COMMIT to the signed SHA256SUMS of the release build with the pinned
// cosign. The control is a build signed by the candidate key that lists its own files. Each refused build differs from
// it in one way: SOURCE_COMMIT relabelled after signing, SHA256SUMS re-summed for the relabel without a signature, the
// whole build re-signed by another key, the agent swapped after signing, a signed build of an earlier commit, and a
// named candidate without the key.
func TestReleaseBuildSignedSource(t *testing.T) {
	cosign := os.Getenv(cosignEnv)
	if cosign == "" {
		t.Skipf("%s is not set", cosignEnv)
	}
	head, older := "0401e034aa6c5b1e9f6d2c4a8b7e3f1d2c5a6b7e", "c2cb0a49bb7d6c2f0e7d3c5b9c8f4e2d3c6b7a8f"
	keys := t.TempDir()
	candidateKey, otherKey := signingKey(t, cosign, keys, "candidate"), signingKey(t, cosign, keys, "other")

	control := signedBuild(t, cosign, candidateKey, head, nil)
	if err := control.signedFrom(head, candidateKey+".pub", cosign); err != nil {
		t.Fatalf("control: the candidate's signed release build was refused: %v", err)
	}
	if err := control.signedFrom("", "", cosign); err != nil {
		t.Fatalf("a local run without a named candidate refused the build: %v", err)
	}
	cases := map[string]func() releaseBuild{
		"relabelled SOURCE_COMMIT": func() releaseBuild {
			return signedBuild(t, cosign, candidateKey, older, func(dir string) { write(t, dir, "SOURCE_COMMIT", head+"\n") })
		},
		"re-summed without a signature": func() releaseBuild {
			return signedBuild(t, cosign, candidateKey, older, func(dir string) {
				write(t, dir, "SOURCE_COMMIT", head+"\n")
				write(t, dir, "SHA256SUMS", sums(t, dir))
			})
		},
		"signed by another key": func() releaseBuild { return signedBuild(t, cosign, otherKey, head, nil) },
		"agent swapped after signing": func() releaseBuild {
			return signedBuild(t, cosign, candidateKey, head, func(dir string) {
				write(t, dir, "linux-amd64/codename-agent", "older agent")
			})
		},
		"signed build of an earlier commit": func() releaseBuild { return signedBuild(t, cosign, candidateKey, older, nil) },
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			if err := build().signedFrom(head, candidateKey+".pub", cosign); err == nil {
				t.Fatal("the release build was accepted as the candidate's")
			} else {
				t.Logf("refused: %v", err)
			}
		})
	}
	if err := control.signedFrom(head, "", cosign); err == nil {
		t.Fatal("a named candidate was accepted without the candidate key")
	}
}

func signingKey(t *testing.T, cosign, dir, name string) string {
	t.Helper()
	generate := exec.Command(cosign, "generate-key-pair", "--output-key-prefix", name)
	generate.Dir, generate.Env = dir, append(os.Environ(), "COSIGN_PASSWORD=")
	if out, err := generate.CombinedOutput(); err != nil {
		t.Fatalf("cosign generate-key-pair: %v %s", err, out)
	}
	return filepath.Join(dir, name)
}

// signedBuild writes a release build of source as local-candidate.sh lays it out (SOURCE_COMMIT, BOM.tsv, the agent,
// SHA256SUMS and its signature bundle), signs it with key and then applies after.
func signedBuild(t *testing.T, cosign, key, source string, after func(dir string)) releaseBuild {
	t.Helper()
	dir := t.TempDir()
	agent := "agent of " + source
	sum := sha256.Sum256([]byte(agent))
	write(t, dir, "SOURCE_COMMIT", source+"\n")
	write(t, dir, "linux-amd64/codename-agent", agent)
	write(t, dir, "BOM.tsv", fmt.Sprintf("platform\tartifact\tdigest\nlinux/amd64\tcodename-agent\tsha256:%x\n", sum))
	write(t, dir, "SHA256SUMS", sums(t, dir))
	sign := exec.Command(cosign, "sign-blob", "--key", key+".key", "--use-signing-config=false", "--tlog-upload=false",
		"--yes", "--bundle", "SHA256SUMS.sigstore.json", "SHA256SUMS")
	sign.Dir, sign.Env = dir, append(os.Environ(), "COSIGN_PASSWORD=")
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("cosign sign-blob: %v %s", err, out)
	}
	if after != nil {
		after(dir)
	}
	content, err := os.ReadFile(filepath.Join(dir, "SOURCE_COMMIT"))
	if err != nil {
		t.Fatal(err)
	}
	return releaseBuild{dir: dir, source: strings.TrimSpace(string(content))}
}

// sums lists the files of a build as sha256sum does.
func sums(t *testing.T, dir string) string {
	t.Helper()
	var listed strings.Builder
	for _, name := range []string{"BOM.tsv", "SOURCE_COMMIT", "linux-amd64/codename-agent"} {
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&listed, "%s  %s\n", hex.EncodeToString(sha256Sum(content)), name)
	}
	return listed.String()
}

func sha256Sum(content []byte) []byte {
	sum := sha256.Sum256(content)
	return sum[:]
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
