//go:build unix

// Package roleexec runs this server binary's local helper commands as a
// control-plane role user.
package roleexec

import (
	"context"
	"errors"
	"os"
	"os/user"
	"slices"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

var errRole = errors.New("role user is not an unprivileged account")

// Run executes this binary with exactly args as uid and the role's groups, and
// returns its standard output.
func Run(ctx context.Context, uid int, args []string) ([]byte, error) {
	role, err := credential(uid)
	if err != nil {
		return nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	program, err := execargv.Approve(execargv.Policy{Path: executable, Directory: "/", Timeout: 6 * time.Second,
		MaxOutput: 512 << 10, AllowArgs: func(input []string) bool { return slices.Equal(args, input) }})
	if err != nil {
		return nil, err
	}
	result, err := program.RunAs(ctx, role, args...)
	if err != nil {
		return nil, err
	}
	return result.Stdout, nil
}

func credential(uid int) (execargv.Role, error) {
	if uid <= 0 || uint64(uid) >= 1<<32-1 {
		return execargv.Role{}, errRole
	}
	role, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return execargv.Role{}, err
	}
	gid, err := strconv.ParseUint(role.Gid, 10, 32)
	if err != nil || gid == 0 {
		return execargv.Role{}, errRole
	}
	names, err := role.GroupIds()
	if err != nil {
		return execargv.Role{}, err
	}
	groups := make([]uint32, 0, len(names))
	for _, name := range names {
		group, err := strconv.ParseUint(name, 10, 32)
		if err != nil || group == 0 {
			return execargv.Role{}, errRole
		}
		groups = append(groups, uint32(group))
	}
	return execargv.Role{UID: uint32(uid), GID: uint32(gid), Groups: groups}, nil
}
