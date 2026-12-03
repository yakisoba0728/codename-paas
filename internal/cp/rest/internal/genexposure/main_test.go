package main

import (
	"bytes"
	"os"
	"testing"
)

func TestExposureGeneration(t *testing.T) {
	manifest, err := os.ReadFile("../../exposure.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want, err := render(manifest)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../forward.gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("stale exposure forwarding methods; run go generate ./internal/cp/rest")
	}
}
