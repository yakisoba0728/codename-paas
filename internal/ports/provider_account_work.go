package ports

type ProviderAccountOutcome string

const (
	ProviderAccountVerified ProviderAccountOutcome = "verified"
	ProviderAccountRejected ProviderAccountOutcome = "rejected"
	ProviderAccountUnknown  ProviderAccountOutcome = "unknown"
)

// ProviderAccountEvidence carries scope observations, never provider credentials.
type ProviderAccountEvidence struct {
	Outcome ProviderAccountOutcome
	Zones   map[string]string
}
