package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestOrigin(t *testing.T) {
	for _, invalid := range []string{
		"", "ftp://manage.example", "https://user@manage.example", "https://manage.example/",
		"https://manage.example?", "https://manage.example:", "https://manage.example:99999",
		"https://manage.example.", "https://[fe80::1%25eth0]", "https://[not-ip]",
	} {
		if _, err := ManagementOrigin(invalid); err == nil {
			t.Errorf("accepted invalid configuration %q", invalid)
		}
	}
	for _, origin := range []string{"http://localhost:8443", "https://[::1]:8443", "https://manage.example"} {
		t.Run(origin, func(t *testing.T) {
			config, err := ManagementOrigin(origin)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			r.Host = config.host
			r.Header.Set("Origin", origin)
			for _, k := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Port", "X-Real-Ip"} {
				r.Header.Set(k, "untrusted")
			}
			if err := config.Check(r); err != nil {
				t.Fatal(err)
			}
			if len(r.Header) != 1 || r.Header.Get("Origin") != origin {
				t.Fatalf("unexpected headers %v", r.Header)
			}
			r.Host = "other.example"
			if err := config.Check(r); !errors.Is(err, errcode.AUTH002) {
				t.Fatalf("bad host: %v", err)
			}
		})
	}
}

func TestUnixOrigin(t *testing.T) {
	local := UnixOrigin()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Host = "unix.invalid"
	if err := local.Check(r); err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", "http://unix.invalid")
	if err := local.Check(r); !errors.Is(err, errcode.AUTH002) {
		t.Fatalf("Unix browser origin: %v", err)
	}
}

func TestReadJSON(t *testing.T) {
	tests := []struct {
		name, body, media string
		chunked           bool
		code              errcode.Code
	}{
		{"accepted", `{"account":"ok"}`, "application/json; charset=utf-8", false, ""},
		{"maximum size", "{}" + strings.Repeat(" ", (1<<20)-2), "application/json", true, ""},
		{"missing", "", "application/json", false, errcode.REQ001},
		{"size header", strings.Repeat(" ", maxJSONBody+1), "application/json", false, errcode.REQ003},
		{"size stream", strings.Repeat(" ", maxJSONBody+1), "application/json", true, errcode.REQ003},
		{"media", "{}", "text/plain", false, errcode.REQ004},
		{"encoding", "{}", "application/json; charset=ascii", false, errcode.REQ004},
		{"bad syntax", "{", "application/json", false, errcode.REQ001},
		{"bad encoding", "{\"a\":\"\xff\"}", "application/json", false, errcode.REQ001},
		{"duplicate", `{"outer":{"a":1,"a":2}}`, "application/json", false, errcode.REQ001},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body *strings.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			if body != nil {
				r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", body)
			}
			r.Header.Set("Content-Type", tt.media)
			if tt.chunked {
				r.ContentLength = -1
			}
			data, err := ReadJSON(httptest.NewRecorder(), r)
			if tt.code == "" {
				if err != nil || string(data) != tt.body {
					t.Fatalf("body %q, error %v", data, err)
				}
			} else if !errors.Is(err, tt.code) {
				t.Fatalf("error %v, want %v", err, tt.code)
			}
		})
	}
}

func TestCheckAccept(t *testing.T) {
	for _, accept := range []string{"", "application/*", "*/*,text/plain", "application/json; q=0.25", "application/json; charset=UTF-8; q=0.5"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		if err := CheckAccept(r); err != nil {
			t.Errorf("rejected %q: %v", accept, err)
		}
	}
	for _, accept := range []string{"application//", "text/plain", "*/*, application/json;q=0", "application/json;q=NaN", "application/json; charset=ascii"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.Header.Set("Accept", accept)
		if err := CheckAccept(r); !errors.Is(err, errcode.REQ005) {
			t.Errorf("accepted %q: %v", accept, err)
		}
	}
}
