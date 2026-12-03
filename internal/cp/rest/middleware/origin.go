package middleware

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
)

type Origin struct {
	value string
	host  string
}

func ManagementOrigin(value string) (Origin, error) {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.User != nil || value != u.Scheme+"://"+u.Host ||
		(u.Scheme != "https" && u.Scheme != "http") || !validHost(u) {
		return Origin{}, errors.New("invalid management origin")
	}
	return Origin{value: value, host: u.Host}, nil
}

func validHost(u *url.URL) bool {
	if u.Port() == "" && strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		if _, err := validate.Port(u.Port()); err != nil {
			return false
		}
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		return addr.Zone() == ""
	}
	name, err := validate.DNSName(u.Hostname())
	return err == nil && name == u.Hostname() && !strings.HasPrefix(u.Host, "[")
}

func UnixOrigin() Origin { return Origin{host: "unix.invalid"} }

func (o Origin) Check(r *http.Request) error {
	if !strings.EqualFold(r.Host, o.host) || r.URL.IsAbs() {
		return errcode.AUTH002
	}
	if origins := r.Header.Values("Origin"); len(origins) != 0 &&
		(len(origins) != 1 || o.value == "" || origins[0] != o.value) {
		return errcode.AUTH002
	}
	// The fixed origin and kernel peer address are the only inputs in IR-1.
	for name := range r.Header {
		if key := strings.ToLower(name); key == "forwarded" || strings.HasPrefix(key, "x-forwarded-") || key == "x-real-ip" {
			delete(r.Header, name)
		}
	}
	return nil
}
