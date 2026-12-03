package bootstrap

import (
	"errors"
	"testing"
)

func TestConfiguration_TrustedTransportShape(t *testing.T) {
	for _, test := range []struct {
		name    string
		gateway string
		want    error
	}{
		{"default HTTPS port", "https://gateway.example", nil},
		{"explicit port", "https://gateway.example:7443/", nil},
		{"zero-padded port", "https://gateway.example:07443", errUsage},
		{"IPv6", "https://[::1]:7443", nil},
		{"missing", "", errUsage},
		{"plaintext", "http://gateway.example:7443", errUsage},
		{"relative", "/gateway", errUsage},
		{"missing host", "https://:7443", errUsage},
		{"empty port", "https://gateway.example:", errUsage},
		{"port zero", "https://gateway.example:0", errUsage},
		{"port overflow", "https://gateway.example:65536", errUsage},
		{"credentials", "https://credential@gateway.example", errUsage},
		{"path", "https://gateway.example/stream", errUsage},
		{"query", "https://gateway.example/?opt=1", errUsage},
		{"fragment", "https://gateway.example/#fragment", errUsage},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := gatewayConfiguration([]string{"--gateway", test.gateway}); !errors.Is(err, test.want) {
				t.Fatalf("configuration error = %v; want %v", err, test.want)
			}
		})
	}
}
