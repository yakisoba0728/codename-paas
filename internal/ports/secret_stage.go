package ports

type StorageCiphertext struct {
	KeyID string
	Data  []byte
}

type SecretStageIntent struct {
	Plan    ChangePlan
	Stage   StagedValueRef
	Version SecretVersionRef
}

type SealedSecretStage struct {
	Payload StorageCiphertext
	MAC     Digest
}
