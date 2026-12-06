package secretfiles

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// RunDockerEntrypoint receives secrets on the one-shot Docker stdin stream.
// Only the final workload process receives the compat environment values.
func RunDockerEntrypoint(ctx context.Context, args []string) (int, error) {
	if os.Getuid() != runtime.WorkloadUID || os.Getgid() != runtime.WorkloadGID || !isTmpfs(runtime.WorkloadSecretDir) {
		return 2, ErrVolume
	}
	root, err := os.OpenRoot(runtime.WorkloadSecretDir)
	if err != nil {
		return 2, ErrVolume
	}
	program, env, err := loadDockerSecrets(root, os.Stdin, args, os.Environ())
	_ = root.Close()
	if err != nil {
		return 2, err
	}
	return execargv.RunContainerWorkload(ctx, program, env)
}

func loadDockerSecrets(root *os.Root, input io.Reader, args, env []string) ([]string, []string, error) {
	var refs []work.RuntimeSecret
	for len(args) != 0 && args[0] != "--" {
		arg := args[0]
		args = args[1:]
		if len(arg) < 2 || arg[0] != '+' && arg[0] != '-' || !work.ValidRuntimeSecretKey(arg[1:]) {
			return nil, nil, ErrDelivery
		}
		// The wrapper receives names and modes. Versions stay in the agent.
		refs = append(refs, work.RuntimeSecret{Key: arg[1:], Compat: arg[0] == '+', Version: work.ID{1}})
	}
	if len(args) < 2 || args[1] == "" || len(refs) == 0 || !work.ValidRuntimeSecrets(refs) {
		return nil, nil, ErrDelivery
	}
	for _, ref := range refs {
		var err error
		env, err = writeDockerSecret(root, input, ref, env)
		if err != nil {
			return nil, nil, err
		}
	}
	return args[1:], env, nil
}

func writeDockerSecret(root *os.Root, input io.Reader, ref work.RuntimeSecret, env []string) ([]string, error) {
	var size [4]byte
	if _, err := io.ReadFull(input, size[:]); err != nil {
		return nil, ErrDelivery
	}
	length := binary.BigEndian.Uint32(size[:])
	if length == 0 || length > work.MaxRuntimeSecretSize {
		return nil, ErrDelivery
	}
	raw := make([]byte, length)
	defer clear(raw)
	if _, err := io.ReadFull(input, raw); err != nil || ref.Compat && bytes.IndexByte(raw, 0) >= 0 {
		return nil, ErrDelivery
	}
	file, err := root.OpenFile(ref.Key, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return nil, ErrVolume
	}
	_, writeErr := file.Write(raw)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return nil, ErrVolume
	}
	if ref.Compat {
		prefix := ref.Key + "="
		for i, prior := range env {
			if strings.HasPrefix(prior, prefix) {
				env[i] = prefix + string(raw)
				return env, nil
			}
		}
		env = append(env, prefix+string(raw))
	}
	return env, nil
}
