package execargv

import (
	"os"
	"os/exec"
	"testing"
)

func TestChildrenAreBoundToTheCaller(t *testing.T) {
	command := new(exec.Cmd)
	configureCancel(command)
	attributes := command.SysProcAttr
	if attributes == nil || !attributes.Setpgid || attributes.Pdeathsig != os.Kill || command.Cancel == nil {
		t.Fatalf("child process attributes = %+v", attributes)
	}
}
