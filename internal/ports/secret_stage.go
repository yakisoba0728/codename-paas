package ports

import (
	"time"

	"github.com/codename-dev/codename/internal/model"
)

type StorageCiphertext struct {
	KeyID string
	Data  []byte
}

type ApprovedSecretStage struct {
	Scope     model.ScopeRef
	Owner     SubjectID
	Plan      PlanRef
	Stage     StagedValueRef
	ExpiresAt time.Time
	Version   SecretVersionRef
	Payload   StorageCiphertext
}
