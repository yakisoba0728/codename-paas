package secretfiles

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDockerEntrypointSecretFilesArePrivate(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	const file, compat = "secret-file-canary", "secret-compat-canary"
	var frame []byte
	for _, value := range []string{file, compat} {
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(value)))
		frame = append(frame, value...)
	}
	args := []string{"-FILE_TOKEN", "+COMPAT_TOKEN", "--", "/bin/app", "argument"}
	env := []string{"PATH=/usr/bin", "FILE_TOKEN_FILE=/run/secrets/FILE_TOKEN"}
	program, workloadEnv, err := loadDockerSecrets(root, bytes.NewReader(frame), args, env)
	if err != nil || !slices.Equal(program, args[3:]) ||
		!slices.Equal(workloadEnv, append(slices.Clone(env), "COMPAT_TOKEN="+compat)) {
		t.Fatal("앱에 전달한 실행 인수 또는 환경이 다릅니다")
	}
	for key, value := range map[string]string{"FILE_TOKEN": file, "COMPAT_TOKEN": compat} {
		path := filepath.Join(dir, key)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
			t.Fatal("시크릿 파일 권한이 0400이 아닙니다")
		}
		got, err := root.ReadFile(key)
		if err != nil || !bytes.Equal(got, []byte(value)) {
			t.Fatal("시크릿 파일 값이 다릅니다")
		}
	}
}
