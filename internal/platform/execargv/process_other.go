//go:build !unix

package execargv

import "os/exec"

func configureCancel(*exec.Cmd) {}
