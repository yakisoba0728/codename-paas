package github

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppTokenIsBoundAndShortLived(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "app-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	issue, err := LoadAppToken("123", path)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issue()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Destroy()
	if err := token.Reveal(func(raw []byte) error {
		parts := bytes.Split(raw, []byte("."))
		if len(parts) != 3 {
			t.Fatal("invalid token parts")
		}
		signature, err := base64.RawURLEncoding.DecodeString(string(parts[2]))
		if err != nil {
			return err
		}
		digest := sha256.Sum256(bytes.Join(parts[:2], []byte(".")))
		if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
			return err
		}
		claims, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
		if err != nil {
			return err
		}
		var payload struct {
			Issuer    string `json:"iss"`
			IssuedAt  int64  `json:"iat"`
			ExpiresAt int64  `json:"exp"`
		}
		if err := json.Unmarshal(claims, &payload); err != nil {
			return err
		}
		now := time.Now().Unix()
		if payload.Issuer != "123" || payload.IssuedAt > now || payload.ExpiresAt <= now || payload.ExpiresAt-payload.IssuedAt != 540 {
			t.Fatal("invalid App JWT claims")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAppToken("0", path); err == nil {
		t.Fatal("accepted invalid App ID")
	}
}
