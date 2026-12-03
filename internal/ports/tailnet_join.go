package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

type TailnetJoinAdmission struct {
	Organization ID
	Operation    OperationID
	ID           ID
}

type TailnetJoinRedeemer func(context.Context, TailnetJoinAdmission) (secretvalue.Value, time.Time, error)
