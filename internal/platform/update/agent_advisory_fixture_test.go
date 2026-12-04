//go:build linux

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path"
	"testing"
)

type AgentAdvisoryFixture struct {
	Repository Repository
	Version    string
	Artifact   string
	Signature  error
}

// NewAgentAdvisoryFixture publishes signed TUF metadata with a separate,
// locally verified artifact signature for the agent transition test.
func NewAgentAdvisoryFixture(t *testing.T, fault string) AgentAdvisoryFixture {
	t.Helper()
	f := newFixture(t, Agent)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const artifact = "synthetic agent binary"
	signedBytes := []byte(artifact)
	if fault == "signature" {
		signedBytes = []byte("different agent binary")
	}
	bundle := ed25519.Sign(key, signedBytes)
	version := f.release.Version
	var entries map[string]Release
	if fault == "platform" {
		wrong := f.release
		wrong.OS = "unsupported"
		entries = map[string]Release{"latest": wrong, version: wrong}
	}
	assets := map[string]string{"latest": artifact, version: artifact, version + ".sigstore.json": string(bundle)}
	f.publish(t, 1, f.describedTargets(t, 1, entries, assets, f.target[0]))
	if fault == "digest" {
		asset := path.Join("/release/targets", f.release.Channel, f.release.OS, f.release.Arch, f.release.Component, version)
		f.lookup[asset] = []byte("damaged agent binary")
	}
	signature := errors.New("artifact signature does not match the agent binary")
	repo := f.repository(t, func(_ context.Context, artifactPath, bundlePath string) error {
		binary, err := ReadFile(artifactPath, int64(len(artifact)))
		if err != nil {
			return err
		}
		proof, err := ReadFile(bundlePath, ed25519.SignatureSize)
		if err != nil {
			return err
		}
		if !ed25519.Verify(public, binary, proof) {
			return signature
		}
		return nil
	})
	return AgentAdvisoryFixture{repo, version, artifact, signature}
}
