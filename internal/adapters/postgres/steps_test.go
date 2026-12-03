package postgres

import (
	"math"
	"testing"
)

func TestStepNumbersRejectValuesOutsidePostgresRange(t *testing.T) {
	if signedStepNumber(math.MaxInt32) != math.MaxInt32 || signedStepNumber(math.MaxInt32+1) != -1 {
		t.Fatal("step and attempt must fit PostgreSQL integer")
	}
	if signedStepGeneration(math.MaxInt64) != math.MaxInt64 || signedStepGeneration(math.MaxInt64+1) != -1 {
		t.Fatal("trust generation and fence must fit PostgreSQL bigint")
	}
}
