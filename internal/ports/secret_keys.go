package ports

// SecretKeyIDs contains the public fingerprints for one purpose on the worker.
type SecretKeyIDs struct {
	Active  string   `json:"active"`
	Retired []string `json:"retired,omitempty"`
}
