//go:build integration

package agentupgrade

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

// The experimental Sigstore of one run: a Fulcio-shaped CA (root and intermediate), a CT log key and a Rekor-shaped
// log key, all generated in memory for this run and never written outside its directory (ruling R4, S2). Names stay
// under .test (S3).
const (
	labIdentity = "https://ci.codename-lab.test/codename-lab/agent/.github/workflows/release.yml@refs/heads/release"
	labIssuer   = "https://oidc.codename-lab.test"
	rekorOrigin = "rekor.codename-lab.test"
)

var (
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSCTList  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
)

type labCA struct {
	root, intermediate *x509.Certificate
	key, rootKey       *ecdsa.PrivateKey
}

type labSigstore struct {
	ca         labCA
	ct, rekor  *ecdsa.PrivateKey
	start      time.Time
	logEntries int64
}

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func serial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func certificate(t *testing.T, template, parent *x509.Certificate, public any, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newLabCA(t *testing.T, name string, start time.Time) labCA {
	t.Helper()
	rootKey, key := generateKey(t), generateKey(t)
	rootTemplate := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: name, Organization: []string{"codename-lab.test"}},
		NotBefore: start, NotAfter: start.Add(2 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	root := certificate(t, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	intermediate := certificate(t, &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: name + "-intermediate", Organization: []string{"codename-lab.test"}},
		NotBefore: start, NotAfter: start.Add(2 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, BasicConstraintsValid: true, IsCA: true,
	}, root, &key.PublicKey, rootKey)
	return labCA{root: root, intermediate: intermediate, key: key, rootKey: rootKey}
}

func newLabSigstore(t *testing.T) *labSigstore {
	t.Helper()
	start := time.Now().Add(-10 * time.Minute).Truncate(time.Second).UTC()
	return &labSigstore{ca: newLabCA(t, "codename-lab-fulcio", start), ct: generateKey(t), rekor: generateKey(t), start: start}
}

func keyID(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return sum[:]
}

func publicDER(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// trustedRoot holds only the experimental CA, CT log and Rekor keys, no public-good entry (R4).
func (s *labSigstore) trustedRoot(t *testing.T) []byte {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	start := s.start.Format(time.RFC3339)
	log := func(base string, key *ecdsa.PrivateKey) map[string]any {
		return map[string]any{
			"baseUrl": base, "hashAlgorithm": "SHA2_256",
			"publicKey": map[string]any{"rawBytes": b64(publicDER(t, key)), "keyDetails": "PKIX_ECDSA_P256_SHA_256",
				"validFor": map[string]any{"start": start}},
			"logId": map[string]any{"keyId": b64(keyID(t, key))},
		}
	}
	raw, err := json.MarshalIndent(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs":     []any{log("https://"+rekorOrigin, s.rekor)},
		"certificateAuthorities": []any{map[string]any{
			"subject": map[string]any{"organization": "codename-lab.test", "commonName": "codename-lab-fulcio"},
			"uri":     "https://fulcio.codename-lab.test",
			"certChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": b64(s.ca.intermediate.Raw)}, map[string]any{"rawBytes": b64(s.ca.root.Raw)},
			}},
			"validFor": map[string]any{"start": start},
		}},
		"ctlogs": []any{log("https://ctfe.codename-lab.test/lab", s.ct)},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// signing describes one bundle. The zero value besides the artifact is the T1 bundle; each T2 case changes one field.
type signing struct {
	identity, issuer string
	ca               *labCA // nil: the trusted experimental CA
	signed           []byte // nil: the artifact itself
	withoutLog       bool
}

// bundle signs artifact as a Fulcio-shaped short-lived certificate with an embedded SCT, and records it in a one-entry
// Rekor-shaped log with an inclusion promise and an inclusion proof, in the public-good bundle v0.3 layout.
func (s *labSigstore) bundle(t *testing.T, artifact []byte, o signing) []byte {
	t.Helper()
	ca := s.ca
	if o.ca != nil {
		ca = *o.ca
	}
	payload := artifact
	if o.signed != nil {
		payload = o.signed
	}
	now := time.Now().UTC()
	leafKey := generateKey(t)
	identity, err := url.Parse(o.identity)
	if err != nil {
		t.Fatal(err)
	}
	issuerV2, err := asn1.MarshalWithParams(o.issuer, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial(t), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            []*url.URL{identity},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuerV1, Value: []byte(o.issuer)}, {Id: oidIssuerV2, Value: issuerV2}},
	}
	precert := certificate(t, template, ca.intermediate, &leafKey.PublicKey, ca.key)
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: oidSCTList, Value: s.sct(t, precert, ca.intermediate, now)})
	leaf := certificate(t, template, ca.intermediate, &leafKey.PublicKey, ca.key)

	digest := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, leafKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	entries := []any{}
	if !o.withoutLog {
		entries = append(entries, s.logEntry(t, leaf, digest[:], signature, now))
	}
	raw, err := json.MarshalIndent(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{"rawBytes": b64(leaf.Raw)},
			"tlogEntries": entries,
		},
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": b64(digest[:])},
			"signature":     b64(signature),
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// sct returns the RFC 6962 embedded SCT list extension value for the precertificate's TBS.
func (s *labSigstore) sct(t *testing.T, precert, issuer *x509.Certificate, at time.Time) []byte {
	t.Helper()
	timestamp := uint64(at.UnixMilli())
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	tbs := precert.RawTBSCertificate
	var input []byte
	input = append(input, 0, 0) // v1, certificate_timestamp
	input = binary.BigEndian.AppendUint64(input, timestamp)
	input = binary.BigEndian.AppendUint16(input, 1) // precert_entry
	input = append(input, issuerKeyHash[:]...)
	input = append(input, byte(len(tbs)>>16), byte(len(tbs)>>8), byte(len(tbs)))
	input = append(input, tbs...)
	input = binary.BigEndian.AppendUint16(input, 0) // no extensions
	hash := sha256.Sum256(input)
	signature, err := ecdsa.SignASN1(rand.Reader, s.ct, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	var sct []byte
	sct = append(sct, 0) // v1
	sct = append(sct, keyID(t, s.ct)...)
	sct = binary.BigEndian.AppendUint64(sct, timestamp)
	sct = binary.BigEndian.AppendUint16(sct, 0)
	sct = append(sct, 4, 3) // sha256, ecdsa
	sct = binary.BigEndian.AppendUint16(sct, uint16(len(signature)))
	sct = append(sct, signature...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(sct)+2))
	list = binary.BigEndian.AppendUint16(list, uint16(len(sct)))
	list = append(list, sct...)
	value, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// logEntry is a Rekor v1 hashedrekord entry with a signed entry timestamp and a one-leaf inclusion proof under a signed
// checkpoint, the two forms of transparency evidence that verify-blob checks offline.
func (s *labSigstore) logEntry(t *testing.T, leaf *x509.Certificate, digest, signature []byte, at time.Time) map[string]any {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	body, err := json.Marshal(map[string]any{
		"apiVersion": "0.0.1", "kind": "hashedrekord",
		"spec": map[string]any{
			"data": map[string]any{"hash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(digest)}},
			"signature": map[string]any{
				"content":   b64(signature),
				"publicKey": map[string]any{"content": b64(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	index := s.logEntries
	s.logEntries++
	integrated := at.Unix()
	promise, err := json.Marshal(map[string]any{
		"body": b64(body), "integratedTime": integrated, "logID": hex.EncodeToString(keyID(t, s.rekor)), "logIndex": index,
	})
	if err != nil {
		t.Fatal(err)
	}
	promiseHash := sha256.Sum256(promise)
	set, err := ecdsa.SignASN1(rand.Reader, s.rekor, promiseHash[:])
	if err != nil {
		t.Fatal(err)
	}
	root := sha256.Sum256(append([]byte{0}, body...))
	note := rekorOrigin + " - 1\n1\n" + b64(root[:]) + "\n"
	noteHash := sha256.Sum256([]byte(note))
	noteSignature, err := ecdsa.SignASN1(rand.Reader, s.rekor, noteHash[:])
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := note + "\n— " + rekorOrigin + " " + b64(append(keyID(t, s.rekor)[:4:4], noteSignature...)) + "\n"
	decimal := func(n int64) string { return big.NewInt(n).String() }
	return map[string]any{
		"logIndex": decimal(index), "logId": map[string]any{"keyId": b64(keyID(t, s.rekor))},
		"kindVersion":       map[string]any{"kind": "hashedrekord", "version": "0.0.1"},
		"integratedTime":    decimal(integrated),
		"inclusionPromise":  map[string]any{"signedEntryTimestamp": b64(set)},
		"inclusionProof":    map[string]any{"logIndex": "0", "rootHash": b64(root[:]), "treeSize": "1", "hashes": []any{}, "checkpoint": map[string]any{"envelope": checkpoint}},
		"canonicalizedBody": b64(body),
	}
}

// anchorDigests lists the public key digests of the experimental anchors; the ledger keeps only these (S2).
func (s *labSigstore) anchorDigests(t *testing.T) string {
	t.Helper()
	sum := func(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:8]) }
	return "fulcio-root=" + sum(s.ca.root.RawSubjectPublicKeyInfo) + " fulcio-intermediate=" + sum(s.ca.intermediate.RawSubjectPublicKeyInfo) +
		" ct=" + sum(publicDER(t, s.ct)) + " rekor=" + sum(publicDER(t, s.rekor))
}
