package plans

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const planTagPrefix = "\"sha256:"

func ETag(digest work.Digest) string { return planTagPrefix + digest.String() + "\"" }

func ParseIfMatch(header string) (work.Digest, error) {
	if header == "" {
		return work.Digest{}, errcode.PLAN006
	}
	var digest work.Digest
	encoded, ok := strings.CutPrefix(header, planTagPrefix)
	if !ok || len(encoded) != 65 || encoded[64] != '"' || encoded[:64] != strings.ToLower(encoded[:64]) {
		return digest, errcode.PLAN001
	}
	if _, err := hex.Decode(digest[:], []byte(encoded[:64])); err != nil || digest == (work.Digest{}) {
		return work.Digest{}, errcode.PLAN001
	}
	return digest, nil
}

// CanonicalInput projects a validated DTO with no plaintext secrets into a stable object.
func CanonicalInput(dto any) (json.RawMessage, error) {
	if _, raw := dto.(json.RawMessage); raw {
		return nil, errcode.REQ006
	}
	data, err := json.Marshal(dto)
	if err != nil {
		return nil, errcode.REQ006
	}
	return canonicalObject(data)
}

func canonicalObject(data []byte) (json.RawMessage, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || len(data) > 1<<20 || data[0] != '{' || !jsontext.Value(data).IsValid() {
		return nil, errcode.REQ006
	}
	reader := json.NewDecoder(bytes.NewReader(data))
	reader.UseNumber()
	var object map[string]any
	if err := reader.Decode(&object); err != nil {
		return nil, errcode.REQ006
	}
	normalized, err := normalizeNumbers(object)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(normalized)
	if err != nil || len(canonical) > 1<<20 {
		return nil, errcode.REQ006
	}
	return canonical, nil
}

func normalizeNumbers(value any) (any, error) {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			normalized, err := normalizeNumbers(child)
			if err != nil {
				return nil, err
			}
			value[key] = normalized
		}
	case []any:
		for index, child := range value {
			normalized, err := normalizeNumbers(child)
			if err != nil {
				return nil, err
			}
			value[index] = normalized
		}
	case json.Number:
		return canonicalNumber(string(value))
	}
	return value, nil
}

// Preserve integer and decimal precision while making JSONB's expanded numeric form equivalent.
func canonicalNumber(value string) (json.Number, error) {
	sign := ""
	if strings.HasPrefix(value, "-") {
		sign, value = "-", value[1:]
	}
	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(value), "e")
	power := 0
	if hasExponent {
		var err error
		power, err = strconv.Atoi(exponent)
		if err != nil || power < -400 || power > 400 {
			return "", errcode.REQ006
		}
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	if len(whole)+len(fraction) > 400 {
		return "", errcode.REQ006
	}
	power -= len(fraction)
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0", nil
	}
	trimmed := strings.TrimRight(digits, "0")
	point := len(digits) + power
	switch {
	case point <= 0:
		return json.Number(sign + "0." + strings.Repeat("0", -point) + trimmed), nil
	case point >= len(trimmed):
		return json.Number(sign + trimmed + strings.Repeat("0", point-len(trimmed))), nil
	default:
		return json.Number(sign + trimmed[:point] + "." + trimmed[point:]), nil
	}
}

func jsonDigest(purpose string, value any) (work.Digest, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return work.Digest{}, errcode.New(errcode.PLATFORM001, err)
	}
	return sha256.Sum256(append([]byte("codename/"+purpose+"/v1\x00"), data...)), nil
}

func keyDigest(key work.Digest, value string) (work.Digest, error) {
	if len(value) < 16 || len(value) > 128 || strings.IndexFunc(value, invalidKeyCharacter) >= 0 {
		return work.Digest{}, errcode.REQ001
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("codename/plan-idempotency/v1\x00"))
	_, _ = mac.Write([]byte(value))
	var fingerprint work.Digest
	mac.Sum(fingerprint[:0])
	return fingerprint, nil
}

func invalidKeyCharacter(value rune) bool {
	switch {
	case value >= 'a' && value <= 'z', value >= 'A' && value <= 'Z', value >= '0' && value <= '9', value == '-', value == '_':
		return false
	default:
		return true
	}
}
