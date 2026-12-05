package redact

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestText_RedactsBeforeTruncating(t *testing.T) {
	for _, tc := range []struct {
		input  string
		budget int
		want   string
	}{
		{"secret-long secret", 64, Mask},
		{"secret=another-value", 64, Mask},
		{"se\x1b[31mcret", 64, Mask},
		{"\x1b]0;hidden\x07\x1bPdiscard\x1b\\visible\x1b[31m", 64, "visible"},
		{"user\x1b]unterminated", 64, "user"},
		{"\x1b[2Jééé", 5, "éé"},
		{"secret-long", 4, "[RED"},
		{"secret", 0, ""},
		{"Authorization: Other value\ntext", 64, Mask + "text"},
		{"Authorization: Other value\r\n continuation\ntext", 64, Mask + "text"},
		{"bearer token-value", 64, Mask},
		{"proxy-authorization: basic credentials", 64, Mask},
		{"https://user:password@example.com/a", 64, Mask + "example.com/a"},
		{`"password": "with space"`, 64, `"` + Mask},
		{"token=abcd&foo=bar", 64, Mask + "&foo=bar"},
		{"k=tskey-thing", 64, "k=" + Mask},
		{"-----BEGIN PRIVATE KEY-----\nkeymaterial\n-----END PRIVATE KEY-----", 64, Mask},
		{"-----BEGIN PRIVATE KEY-----\nkeymaterial", 64, Mask},
		{"pass\x00word=secret", 64, Mask},
		{"safe\u202Etext", 64, "safetext"},
		{"\xffé", 32, "\uFFFDé"},
	} {
		match := New("secret", "secret-long", "")
		result := match.Text(tc.input, tc.budget)
		// Test pattern-only fields without changing the key itself via exact replacement.
		if strings.Contains(tc.input, "password") || strings.Contains(tc.input, "pass\x00word") {
			result = (Redactor{}).Text(tc.input, tc.budget)
		}
		if result != tc.want || !utf8.ValidString(result) {
			t.Errorf("sanitized %q: got %q, want %q", tc.input, result, tc.want)
		}
	}
}

func TestReplaceMatchesRegexpReplacement(t *testing.T) {
	pieces := []string{
		"", "plain text ", "password=hunter2", "token: 'a b'", "Authorization: Bearer abc", "\r\n\tcontinued", "Cookie: a=b",
		"https://user:pw@host/", "basic Zm9v", "ghp_ABC", "-----BEGIN EC PRIVATE KEY-----\nMIIB\n-----END EC PRIVATE KEY-----",
		"-----begin rsa private key-----", "\x1b[31m", "\x1b]0;title\x07", "\x1bPdcs\x1b\\", "\x1b", "é", "\u200b", Mask,
	}
	for _, pattern := range []*regexp.Regexp{terminal, privateKey, header, credential} {
		for _, first := range pieces {
			for _, second := range pieces {
				value := first + second + first
				if got, want := replace(pattern, value, Mask), pattern.ReplaceAllString(value, Mask); got != want {
					t.Fatalf("%s on %q: got %q, want %q", pattern, value, got, want)
				}
			}
		}
	}
}

func TestTailRedactsBeforeTruncating(t *testing.T) {
	redactor := New("synthetic-canary")
	if got := redactor.Tail("authorization: Bearer hidden", 6); got != "ACTED]" {
		t.Fatalf("authorization tail = %q", got)
	}
	if got := redactor.Tail("prefix synthetic-canary", 4); got != "TED]" {
		t.Fatalf("known secret tail = %q", got)
	}
	if got := redactor.Tail("abc한글!", 5); got != "글!" {
		t.Fatalf("UTF-8 tail = %q", got)
	}
}
