package validate

import (
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid canonical value")

// UUID accepts the lowercase, hyphenated wire representation.
func UUID(value string) error {
	if len(value) != 36 {
		return ErrInvalid
	}
	for i, char := range []byte(value) {
		switch i {
		case 8, 13, 18, 23:
			if char != '-' {
				return ErrInvalid
			}
		default:
			isHex := char >= '0' && char <= '9' || char >= 'a' && char <= 'f'
			if !isHex {
				return ErrInvalid
			}
		}
	}
	return nil
}

// DNSName canonicalizes ASCII DNS names, including pre-encoded IDNA A-labels.
func DNSName(value string) (string, error) {
	value = strings.TrimSuffix(value, ".")
	if len(value) == 0 || len(value) > 253 {
		return "", ErrInvalid
	}
	for label := range strings.SplitSeq(value, ".") {
		if !dnsLabel(label) {
			return "", ErrInvalid
		}
	}
	return strings.ToLower(value), nil
}

func dnsLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		valid := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
		if !valid {
			return false
		}
	}
	return true
}

// Port accepts decimal TCP or UDP ports in canonical text form.
func Port(value string) (uint16, error) {
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != value {
		return 0, ErrInvalid
	}
	return uint16(port), nil
}

// RelativePath validates slash-separated names before opening them with os.Root.
func RelativePath(value string) error {
	if value == "." || len(value) > 4096 || !fs.ValidPath(value) || strings.ContainsAny(value, "\\:") ||
		strings.ContainsFunc(value, unicode.IsControl) {
		return ErrInvalid
	}
	return nil
}

// IntRange validates an inclusive numeric range.
func IntRange(value, minValue, maxValue int64) error {
	if value < minValue || value > maxValue {
		return ErrInvalid
	}
	return nil
}

// Text checks a UTF-8 byte limit and excludes control characters.
func Text(value string, maxBytes int) error {
	if len(value) > maxBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ErrInvalid
	}
	return nil
}
