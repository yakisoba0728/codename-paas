package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/spf13/cobra"
)

func stepUpFromFile(cmd *cobra.Command) (string, error) {
	proof, err := privateInput(cmd, "step-up-file", 45)
	if err != nil {
		return "", err
	}
	if !stepUpPattern.MatchString(proof) {
		return "", issue(errcode.CLI001, "invalid", "--step-up-file")
	}
	return proof, nil
}

func privateInput(cmd *cobra.Command, flag string, limit int64) (string, error) {
	path, _ := cmd.Flags().GetString(flag)
	if path == "" {
		return "", issue(errcode.CLI001, "required", "--"+flag)
	}
	invalid := issue(errcode.CLI001, "invalid", "--"+flag)
	if os.IsPathSeparator(path[len(path)-1]) {
		return "", invalid
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", invalid
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !validate.OwnedByRootOrUser(info) {
		return "", invalid
	}
	file, err := root.Open(name)
	if err != nil {
		return "", invalid
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0o077 != 0 {
		return "", invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	defer clear(data)
	value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if err != nil || int64(len(data)) > limit {
		return "", invalid
	}
	if flag == "step-up-file" && stepUpPattern.MatchString(value) {
		current, statErr := root.Lstat(name)
		if statErr != nil || !os.SameFile(opened, current) || root.Remove(name) != nil {
			return "", invalid
		}
	}
	return value, nil
}

type secretOutput struct {
	file    *os.File
	root    *os.Root
	name    string
	written bool
}

func newSecretOutput(cmd *cobra.Command, flag string) (*secretOutput, error) {
	path, _ := cmd.Flags().GetString(flag)
	if path == "" {
		return nil, issue(errcode.CLI001, "required", "--"+flag)
	}
	if os.IsPathSeparator(path[len(path)-1]) {
		return nil, issue(errcode.CLI001, "invalid", "--"+flag)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, issue(errcode.CLI001, "invalid", "--"+flag)
	}
	name := filepath.Base(path)
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, issue(errcode.CLI001, "invalid", "--"+flag)
	}
	return &secretOutput{file: file, root: root, name: name}, nil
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
	defer func() { _ = output.root.Close() }()
	if !output.written {
		before, err := output.file.Stat()
		_ = output.file.Close()
		after, statErr := output.root.Lstat(output.name)
		if err == nil && statErr == nil && os.SameFile(before, after) {
			_ = output.root.Remove(output.name)
		}
	}
}
