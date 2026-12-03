package postgres

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// The store refuses an internal registry origin before it reads anything,
// apart from the API's check. A zero transaction has no database to reach.
func TestRegistryPlanRefusesInternalOrigins(t *testing.T) {
	tx := &tenantTx{}
	for _, origin := range []string{"https://169.254.169.254", "https://127.0.0.1:5000", "https://[::1]", "https://10.0.0.1"} {
		func() {
			defer func() {
				if recover() != nil {
					t.Errorf("%s: registry plan reached the database", origin)
				}
			}()
			input := ports.SupplyRegistryPlan{Name: "registry", Origin: origin, Repository: "fixture/app"}
			if _, err := tx.planRegistry(t.Context(), pgtype.UUID{}, input, &PlanEvaluation{}); !errors.Is(err, errcode.REQ006) {
				t.Errorf("%s: error = %v, want E-REQ-006", origin, err)
			}
		}()
	}
}
