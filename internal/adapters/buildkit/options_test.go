package buildkit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFrontendOptionsPreserveDefaultDockerfileCommand(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"Dockerfile", "Containerfile"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("FROM scratch\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options, err := (Request{}).frontendOptions(root)
	if err != nil || len(options) != 0 {
		t.Fatalf("default Dockerfile options = %v, %v", options, err)
	}
	options, err = (Request{Dockerfile: "Containerfile", Platform: "linux/arm64", Target: "app",
		Arguments: map[string]string{"MODE": "release"}}).frontendOptions(root)
	want := []string{"--opt=filename=Containerfile", "--opt=platform=linux/arm64", "--opt=target=app", "--opt=build-arg:MODE=release"}
	if err != nil || !slices.Equal(options, want) {
		t.Fatalf("explicit BuildKit options = %v, %v", options, err)
	}
}
