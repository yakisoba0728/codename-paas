package validate

import (
	"bytes"
	"regexp"
)

var registryBearer = regexp.MustCompile(`^[A-Za-z0-9_.~+/-]+=*$`)

type RegistryCredential struct {
	Username, Password, Token []byte
}

// ParseRegistryCredential returns slices of value, which remains owned by the caller.
func ParseRegistryCredential(value []byte) (RegistryCredential, error) {
	if len(value) == 0 || len(value) > 8192 {
		return RegistryCredential{}, ErrRegistryReference
	}
	if user, password, basic := bytes.Cut(value, []byte(":")); basic {
		if len(user) == 0 || len(password) == 0 || bytes.ContainsAny(value, "\r\n\x00") {
			return RegistryCredential{}, ErrRegistryReference
		}
		return RegistryCredential{Username: user, Password: password}, nil
	}
	if !RegistryBearer(value) {
		return RegistryCredential{}, ErrRegistryReference
	}
	return RegistryCredential{Token: value}, nil
}

// RegistryBearer accepts an already issued bearer token, without a Basic credential fallback.
func RegistryBearer(value []byte) bool {
	return len(value) <= 8192 && registryBearer.Match(value)
}
