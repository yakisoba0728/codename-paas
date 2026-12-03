package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const Mask = "[REDACTED]"

var (
	terminal   = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\|$)|[PX^_][^\x1b]*(?:\x1b\\|$)|[ -/]*[@-Z\\-_])`)
	privateKey = regexp.MustCompile(`(?is)-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)`)
	header     = regexp.MustCompile(`(?im)\b(?:proxy-authorization|authorization|set-cookie|cookie)[ \t]*:[^\r\n]*(?:\r?\n[ \t][^\r\n]*)*`)
	credential = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://[^\s/@]+@|\b(?:bearer|basic)\s+[^\s,;]+|\b(?:access[_-]?token|api[_-]?key|client[_-]?secret|password|passwd|token|secret)\b["']?\s*[:=]\s*(?:"[^"\r\n]*(?:"|$)|'[^'\r\n]*(?:'|$)|[^\s&,;]+)|\b(?:cdn_(?:ci|pat)_|tskey-|ghp_|gho_|github_pat_)[a-z0-9_-]+)`)
)

// Redactor combines common credential patterns with caller-provided exact secret values.
type Redactor struct {
	exact *strings.Replacer
}

// New copies known nonempty values into an immutable matcher.
func New(values ...string) Redactor {
	patterns := make([]string, 0, len(values)*2)
	for _, value := range values {
		patterns = append(patterns, value, clean(value))
	}
	slices.SortFunc(patterns, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, len(patterns)*2)
	for _, pattern := range patterns {
		if pattern != "" {
			pairs = append(pairs, pattern, "")
		}
	}
	return Redactor{exact: strings.NewReplacer(pairs...)}
}

// Text redacts before truncation so the budget cannot expose a credential prefix.
func (redactor Redactor) Text(value string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if redactor.contains(value) || redactor.contains(clean(value)) {
		return Mask[:min(maxBytes, len(Mask))]
	}
	value = replace(terminal, value, "")
	value = replace(privateKey, value, Mask)
	value = replace(header, value, Mask)
	value = replace(credential, value, Mask)
	value = clean(value)
	value = replace(credential, value, Mask)
	if len(value) <= maxBytes {
		return value
	}
	for !utf8.RuneStart(value[maxBytes]) {
		maxBytes--
	}
	return value[:maxBytes]
}

// replace matches like ReplaceAllString but copies only when something matches, and most log lines match nothing.
func replace(pattern *regexp.Regexp, value, with string) string {
	matches := pattern.FindAllStringIndex(value, -1)
	if matches == nil {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	last := 0
	for _, match := range matches {
		out.WriteString(value[last:match[0]])
		out.WriteString(with)
		last = match[1]
	}
	out.WriteString(value[last:])
	return out.String()
}

func (redactor Redactor) contains(value string) bool {
	return redactor.exact != nil && redactor.exact.Replace(value) != value
}

func clean(value string) string {
	return strings.Map(func(char rune) rune {
		if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) {
			return -1
		}
		return char
	}, replace(terminal, value, ""))
}
