package ports

// SecretKeyIDs contains the public fingerprints for one purpose on the worker.
// Retired lists every inactive key; Compromised is the subset that must not
// seal new values. APIConfirmed reports whether the API's last comparison used
// the active key.
type SecretKeyIDs struct {
	Active       string   `json:"active"`
	Retired      []string `json:"retired,omitempty"`
	Compromised  []string `json:"compromised,omitempty"`
	APIConfirmed bool     `json:"api_confirmed,omitempty"`
}
