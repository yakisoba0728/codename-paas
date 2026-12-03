package cli

import (
	"context"
	"testing"
)

func TestNonInteractiveModeCannotPromptForApply(t *testing.T) {
	for _, tc := range []struct {
		flag bool
		env  string
	}{{true, ""}, {false, "1"}} {
		state := &session{Options: Options{CanPrompt: true, ConfirmChange: func(context.Context) (bool, error) { return true, nil },
			Getenv: func(string) string { return tc.env }}, nonInteractive: tc.flag}
		if state.canConfirm() {
			t.Errorf("noninteractive flag=%t env=%q allowed confirmation", tc.flag, tc.env)
		}
	}
}
