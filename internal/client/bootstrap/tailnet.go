package bootstrap

import (
	"context"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

func (options Options) joinTOTPPrompt() func(context.Context) (string, error) {
	if terminal(options.Stdout) {
		return func(ctx context.Context) (string, error) {
			return options.readTOTP(ctx, "join.mfa-prompt")
		}
	}
	return nil
}

func (options Options) readTOTP(ctx context.Context, prompt string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = tty.Close() }()
	if _, err := fmt.Fprintln(tty, options.text(prompt)); err != nil {
		return "", err
	}
	code, err := term.ReadPassword(int(tty.Fd()))
	defer clear(code)
	_, _ = fmt.Fprintln(tty)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(code)), ctx.Err()
}
