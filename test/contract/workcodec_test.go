package contract_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/proto"
)

type agentVector struct {
	SigningInput string `json:"signing_input_hex"`
	Canonical    string `json:"canonical_hex"`
	SHA256       string `json:"sha256"`
	Ed25519      string `json:"ed25519"`
	Proof        string `json:"x25519_hkdf_hmac"`
	InitialInput string `json:"initial_input_digest"`
	RenewedInput string `json:"renewed_input_digest"`
	StableInput  string `json:"stable_input_projection"`
}

func TestKubernetesInventoryReservesAllocatable(t *testing.T) {
	node := (&agentv1.KubernetesNode{}).ProtoReflect().Descriptor()
	if node.Fields().ByNumber(5) != nil || !node.ReservedRanges().Has(5) || !node.ReservedNames().Has("allocatable") {
		t.Fatal("KubernetesNode must reserve the allocatable name and field number")
	}
	// Field 5 is length-delimited in draft inventory reports.
	draft := []byte{0x2a, 0x00}
	if err := proto.Unmarshal(draft, &agentv1.KubernetesNode{}); err != nil {
		t.Fatalf("draft field is no longer readable as protobuf: %v", err)
	}
	if err := workcodec.Decode(draft, &agentv1.KubernetesNode{}); err == nil {
		t.Fatal("signed wire codec accepted a retired field")
	}
}

func TestAgentVectors(t *testing.T) {
	vectors := loadVectors(t)
	key := ed25519.NewKeyFromSeed(sequence(0))
	constructors := map[string]proto.Message{
		"work-input":                                &agentv1.WorkInput{},
		"work-input-edge-binding":                   &agentv1.WorkInput{},
		"work-input-route-transition":               &agentv1.WorkInput{},
		"work-input-kubernetes-route":               &agentv1.WorkInput{},
		"route-backend-health":                      &agentv1.WorkInput{},
		"kubernetes-revision-prepare":               &agentv1.WorkInput{},
		"kubernetes-revision-shift":                 &agentv1.WorkInput{},
		"docker-revision-restart":                   &agentv1.WorkInput{},
		"kubernetes-revision-restart":               &agentv1.WorkInput{},
		"docker-revision-retire-instance":           &agentv1.WorkInput{},
		"work-key":                                  &agentv1.SignedEnvelope{},
		"work-envelope":                             &agentv1.SignedEnvelope{},
		"hello-checkpoint":                          &agentv1.HelloResult{},
		"hello-checkpoint-regressed":                &agentv1.HelloResult{},
		"session-lease":                             &agentv1.SessionLease{},
		"data-stream-grant":                         &agentv1.DataStreamGrant{},
		"certificate-renewal":                       &agentv1.CertificateRenewal{},
		"enrollment-poll":                           &agentv1.EnrollmentPoll{},
		"trust-transition":                          &agentv1.TrustTransition{},
		"work-receipt":                              &agentv1.WorkReceipt{},
		"observation-kubernetes-inventory":          &agentv1.Observation{},
		"observation":                               &agentv1.Observation{},
		"observation-route-transition":              &agentv1.Observation{},
		"observation-route-address":                 &agentv1.Observation{},
		"observation-two-unsorted-slots":            &agentv1.Observation{},
		"journal-proof":                             &agentv1.JournalProof{},
		"journal-proof-regression":                  &agentv1.JournalProof{},
		"journal-proof-regression-envelope":         &agentv1.JournalProof{},
		"heartbeat":                                 &agentv1.Heartbeat{},
		"heartbeat-observation-watermarks":          &agentv1.Heartbeat{},
		"log-batch":                                 &agentv1.LogBatch{},
		"log-gap":                                   &agentv1.LogGap{},
		"observation-docker-serving-revisions":      &agentv1.Observation{},
		"schedule-lease":                            &agentv1.ScheduleLease{},
		"receipt-ack":                               &agentv1.ReceiptAck{},
		"sealing-key-enroll":                        &agentv1.SealingKeyBinding{},
		"sealing-key-return":                        &agentv1.SealingKeyBinding{},
		"sealing-key-rotate":                        &agentv1.SealingKeyBinding{},
		"heartbeat-renewal-confirmation":            &agentv1.Heartbeat{},
		"observation-rollout-evidence":              &agentv1.Observation{},
		"renewal-lease-prepare":                     &agentv1.SessionLease{},
		"work-envelope-kubernetes-labels":           &agentv1.SignedEnvelope{},
		"work-receipt-edge-unknown":                 &agentv1.WorkReceipt{},
		"work-receipt-run-build-completed-build":    &agentv1.WorkReceipt{},
		"work-receipt-run-build-completed-node":     &agentv1.WorkReceipt{},
		"work-receipt-run-build-completed-platform": &agentv1.WorkReceipt{},
		"work-receipt-run-build-completed-success":  &agentv1.WorkReceipt{},
		"work-receipt-run-build-rejected-input":     &agentv1.WorkReceipt{},
		"work-receipt-run-build-rejected-node":      &agentv1.WorkReceipt{},
		"secret-delivery-binding":                   &agentv1.SecretDeliveryBinding{},
	}
	constructors["work-receipt-run-build-completed-build-limit"] = &agentv1.WorkReceipt{}
	if len(vectors) != len(constructors) {
		t.Fatalf("fixtures: %d, covered: %d", len(vectors), len(constructors))
	}
	for name, message := range constructors {
		t.Run(name, func(t *testing.T) {
			vector, ok := vectors[name]
			if !ok {
				t.Fatal("fixture not found")
			}
			encoded, err := encodeVector(t, name, vector, message, vectors)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(encoded)
			assertHex(t, digest[:], vector.SHA256)
			if vector.Ed25519 != "" {
				assertHex(t, ed25519.Sign(key, encoded), vector.Ed25519)
			}
			if vector.Proof != "" {
				checkSealingProof(t, digest, message.(*agentv1.SealingKeyBinding), vector)
			}
		})
	}
}

func encodeVector(t *testing.T, name string, vector agentVector, message proto.Message, vectors map[string]agentVector) ([]byte, error) {
	t.Helper()
	if vector.Canonical != "" {
		canonical := unhex(t, vector.Canonical)
		decodeVector(t, canonical, message)
		return workcodec.Canonical(message)
	}
	input := unhex(t, vector.SigningInput)
	_, canonical, found := bytes.Cut(input, []byte{0})
	if !found {
		t.Fatal("missing signing prefix")
	}
	decodeVector(t, canonical, message)
	switch msg := message.(type) {
	case *agentv1.SignedEnvelope:
		workInput := new(agentv1.WorkInput)
		fixture := "work-input"
		if name == "work-envelope-kubernetes-labels" {
			fixture = "kubernetes-revision-prepare"
		}
		decodeVector(t, unhex(t, vectors[fixture].Canonical), workInput)
		msg.Input = workInput
		if name == "work-key" {
			return workcodec.WorkKeyInput(msg)
		}
		msg.Signature = unhex(t, vector.Ed25519)
		if err := workcodec.CheckEnvelopeDigests(msg); err != nil {
			t.Fatal(err)
		}
	case *agentv1.SessionLease:
		if name == "renewal-lease-prepare" {
			return workcodec.RenewalLeasePrepareInput(msg)
		}
	case *agentv1.WorkReceipt:
		msg.ReportProof.Signature = unhex(t, vector.Ed25519)
	case *agentv1.Observation:
		shuffleObservationVector(name, msg)
		msg.ReportProof.Signature = unhex(t, vector.Ed25519)
	case *agentv1.Heartbeat:
		if name == "heartbeat-observation-watermarks" {
			watermarks := msg.ObservationWatermarks
			watermarks[0], watermarks[1] = watermarks[1], watermarks[0]
		}

		msg.ReportProof.Signature = unhex(t, vector.Ed25519)
	case *agentv1.ReceiptAck:
		msg.ResourceWatermarks[0], msg.ResourceWatermarks[1] = msg.ResourceWatermarks[1], msg.ResourceWatermarks[0]
		msg.Signature = unhex(t, vector.Ed25519)
	case *agentv1.HelloResult:
		msg.CheckpointProof.Signature = unhex(t, vector.Ed25519)
	case *agentv1.DataStreamGrant:
		msg.Grant = unhex(t, vector.Ed25519)
	case *agentv1.CertificateRenewal:
		msg.ReportProof.Signature = unhex(t, vector.Ed25519)
	case *agentv1.EnrollmentPoll:
		msg.Proof = unhex(t, vector.Ed25519)
	case *agentv1.JournalProof:
		msg.ReportProof.Signature = unhex(t, vector.Ed25519)
	}
	result, err := workcodec.SigningInput(message)
	if err == nil && !bytes.Equal(result, input) {
		t.Fatal("signing input differs from blueprint")
	}
	return result, err
}

func shuffleObservationVector(name string, msg *agentv1.Observation) {
	if name == "observation-docker-serving-revisions" {
		instances := msg.Resources[0].DockerServingRevisions
		instances[0], instances[1] = instances[1], instances[0]
	}
	if name == "observation-route-transition" {
		backends := msg.Resources[0].RouteTransitionEvidence.Backends
		backends[0], backends[1] = backends[1], backends[0]
	}
	if name == "observation-kubernetes-inventory" {
		nodes := msg.KubernetesInventory.Nodes
		node := nodes[0]
		nodes[0], nodes[1] = nodes[1], nodes[0]
		node.Labels[0], node.Labels[1] = node.Labels[1], node.Labels[0]
		node.Taints[0], node.Taints[1] = node.Taints[1], node.Taints[0]
	}
	if name == "observation-route-address" {
		ips := msg.Resources[1].RouteAddressEvidence.PublicIps
		ips[0], ips[1] = ips[1], ips[0]
	}
	if name == "observation-two-unsorted-slots" || name == "observation-route-address" {
		msg.Capabilities[0], msg.Capabilities[1] = msg.Capabilities[1], msg.Capabilities[0]
		msg.Resources[0].Conditions[0], msg.Resources[0].Conditions[1] = msg.Resources[0].Conditions[1], msg.Resources[0].Conditions[0]
		msg.Resources[0], msg.Resources[1] = msg.Resources[1], msg.Resources[0]
	}
}

func TestResealPreservesWorkDigest(t *testing.T) {
	vector := loadVectors(t)["secret-delivery-binding"]
	secret := &agentv1.SecretVersionRef{
		VersionId: uid(19), Purpose: "runtime", Key: "credential",
		Delivery: agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE,
	}
	delivery := &agentv1.DeliverSecret{
		Secret: secret, DestinationRef: uid(6), SealedValue: []byte("fixture-1"),
		DeliveryKeyId: sequence(0), SecretId: uid(20),
	}
	input := &agentv1.WorkInput{Action: &agentv1.WorkInput_DeliverSecret{DeliverSecret: delivery}}
	envelope := &agentv1.SignedEnvelope{SigningFormat: 1, Action: agentv1.Action_ACTION_DELIVER_SECRET, Input: input}
	before := assertInputDigest(t, input, vector.InitialInput)
	workBefore, err := workcodec.WorkDigest(envelope)
	if err != nil {
		t.Fatal(err)
	}
	delivery.SealedValue = []byte("fixture-2")
	renewedKey := sha256.Sum256(sequence(0))
	delivery.DeliveryKeyId = renewedKey[:]
	after := assertInputDigest(t, input, vector.RenewedInput)
	workAfter, err := workcodec.WorkDigest(envelope)
	if err != nil || before == after || workBefore != workAfter {
		t.Fatalf("resealing changed the wrong digest: %v", err)
	}
	delivery.SealedValue, delivery.DeliveryKeyId = nil, nil
	assertInputDigest(t, input, vector.StableInput)
	delivery.SecretId = uid(21)
	changed, err := workcodec.WorkDigest(envelope)
	if err != nil || changed == workBefore {
		t.Fatalf("changing the secret did not change the work digest: %v", err)
	}
}

func checkSealingProof(t *testing.T, digest [32]byte, binding *agentv1.SealingKeyBinding, vector agentVector) {
	t.Helper()
	node, err := ecdh.X25519().NewPrivateKey(sequence(32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := ecdh.X25519().NewPublicKey(binding.Challenge.EphemeralPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := node.ECDH(verifier)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := hkdf.Key(sha256.New, shared, binding.Challenge.Nonce, "codename.agent.v1/sealing-key-pop/1", 32)
	if err != nil {
		t.Fatal(err)
	}
	proof := hmac.New(sha256.New, derived)
	_, _ = proof.Write(digest[:])
	assertHex(t, proof.Sum(nil), vector.Proof)
}

func assertInputDigest(t *testing.T, input *agentv1.WorkInput, expected string) [32]byte {
	t.Helper()
	digest, err := workcodec.InputDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, digest[:], expected)
	return digest
}

func assertHex(t *testing.T, data []byte, expected string) {
	t.Helper()
	if actual := hex.EncodeToString(data); actual != expected {
		t.Fatalf("got %s, want %s", actual, expected)
	}
}

func decodeVector(t *testing.T, bytes []byte, message proto.Message) {
	t.Helper()
	if err := workcodec.Decode(bytes, message); err != nil {
		t.Fatal(err)
	}
}

func loadVectors(t *testing.T) map[string]agentVector {
	t.Helper()
	var vectors map[string]agentVector
	if err := json.NewDecoder(openFile(t, "testdata/agent-preimages.json")).Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func unhex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sequence(start byte) []byte {
	data := make([]byte, 32)
	for i := range data {
		data[i] = start + byte(i)
	}
	return data
}

func uid(number int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", number)
}
