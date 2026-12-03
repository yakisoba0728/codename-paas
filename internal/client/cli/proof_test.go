package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestSecretFileRejectsTrailingSeparator(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.Flags().String("secret", dir+string(os.PathSeparator), "")
	if output, err := newSecretOutput(cmd, "secret"); err == nil {
		output.close()
		t.Error("directory path was accepted for secret output")
	}
	if err := os.WriteFile(filepath.Join(dir, "keys"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := privateInput(cmd, "secret", 64); err == nil {
		t.Error("directory path selected a same-named secret file inside it")
	}
}
