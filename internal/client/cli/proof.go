package cli

import (
	"io"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/spf13/cobra"
)

func stepUpFromFile(cmd *cobra.Command) (string, error) {
	path, _ := cmd.Flags().GetString("step-up-file")
	if path == "" {
		return "", issue(errcode.CLI001, "required", "--step-up-file")
	}
	invalid := issue(errcode.CLI001, "invalid", "--step-up-file")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !validate.OwnedByRootOrUser(info) {
		return "", invalid
	}
	file, err := os.Open(path) // #nosec G304 -- Read the selected private file after checking its type, owner and permissions.
	if err != nil {
		return "", invalid
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0o077 != 0 {
		return "", invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, 46))
	defer clear(data)
	proof := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if err != nil || !stepUpPattern.MatchString(proof) {
		return "", invalid
	}
	return proof, nil
}

type secretOutput struct {
	file    *os.File
	written bool
}

func newSecretOutput(cmd *cobra.Command, flag string) (*secretOutput, error) {
	path, _ := cmd.Flags().GetString(flag)
	if path == "" {
		return nil, issue(errcode.CLI001, "required", "--"+flag)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- The user selects a new, owner-only destination.
	if err != nil {
		return nil, issue(errcode.CLI001, "invalid", "--"+flag)
	}
	return &secretOutput{file: file}, nil
}

func (output *secretOutput) write(value string) error {
	if _, err := io.WriteString(output.file, value+"\n"); err != nil {
		return issue(errcode.PLATFORM001, "credential-output", "")
	}
	if err := output.file.Sync(); err != nil {
		return issue(errcode.PLATFORM001, "credential-output", "")
	}
	if err := output.file.Close(); err != nil {
		return issue(errcode.PLATFORM001, "credential-output", "")
	}
	output.written = true
	return nil
}

func (output *secretOutput) close() {
	if !output.written {
		before, err := output.file.Stat()
		_ = output.file.Close()
		after, statErr := os.Lstat(output.file.Name())
		if err == nil && statErr == nil && os.SameFile(before, after) {
			_ = os.Remove(output.file.Name())
		}
	}
}
