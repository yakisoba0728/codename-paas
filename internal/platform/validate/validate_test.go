package validate

import (
	"strings"
	"testing"
)

func TestUUID(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"00000000-0000-4000-8000-000000000001", true},
		{"ABCDEF00-0000-4000-8000-000000000001", false},
		{"000000000000-4000-8000-000000000001", false},
		{"00000000-0000-4000-8000-1", false},
	} {
		if err := UUID(tc.value); (err == nil) != tc.valid {
			t.Errorf("UUID(%q): %v", tc.value, err)
		}
	}
}

func TestDNSName(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"WWW.Example.COM.", "www.example.com"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"bücher.example", ""},
		{"example..", ""},
		{"-example.com", ""},
		{"example-.com", ""},
		{"a_b.example", ""},
		{strings.Repeat("a", 64), ""},
		{strings.Repeat("abcd.", 64), ""},
	} {
		got, err := DNSName(tc.input)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("DNSName(%q) = %q, %v", tc.input, got, err)
		}
	}
}

func TestPort(t *testing.T) {
	for _, value := range []string{"0", "65536", "-1", "01", "+443", "", " 443"} {
		if _, err := Port(value); err == nil {
			t.Errorf("accepted port %q", value)
		}
	}
	if got, err := Port("65535"); got != 65535 || err != nil {
		t.Errorf("maximum port: %d, %v", got, err)
	}
}

func TestPathAndText(t *testing.T) {
	for _, value := range []string{".", "../x", "/root", "a/../x", "a//b", "a\\b", "a:b", "a\x00b", strings.Repeat("a", 4097)} {
		if err := RelativePath(value); err == nil {
			t.Errorf("accepted path %q", value)
		}
	}
	if RelativePath("certs/node.pem") != nil {
		t.Fatal("valid path rejected")
	}
	for _, value := range []string{"\xff", "a\nx", "abc", "길"} {
		if err := Text(value, 2); err == nil {
			t.Errorf("accepted text %q", value)
		}
	}
	if Text("é", 2) != nil || IntRange(2, 1, 2) != nil || IntRange(3, 1, 2) == nil {
		t.Fatal("normal bounds failed")
	}
}
