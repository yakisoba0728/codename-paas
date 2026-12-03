//go:build linux

package cpipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestFrameBounds(t *testing.T) {
	for _, data := range [][]byte{
		binary.BigEndian.AppendUint32(nil, maxBody+1),
		{0, 0, 0, 2, '{'},
		{0, 0, 0, 3, '{', '}', '{'},
	} {
		if _, err := readFrame[request](bytes.NewReader(data)); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
}

func TestSocketPreservesExistingEntry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root UID")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "test.sock")
	if err := os.WriteFile(path, []byte("sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := Endpoint{path, 1}
	if os.Geteuid() == 1 {
		e.PeerUID = 2
	}
	if _, err := StartSigner(t.Context(), e, probeSigner{}.SignApprovedStep); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bind to existing path: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

type probeSigner struct{}

func (probeSigner) SignApprovedStep(_ context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	if ref.Key.Step != 3 || ref.Fence.Key != ref.Key || ref.Fence.Token != 9 {
		return ports.SignedEnvelope{}, ErrDenied
	}
	return ports.SignedEnvelope(ports.NewWirePayload([]byte("probe response"))), nil
}

func TestPeerProcess(t *testing.T) {
	mode := os.Getenv("CN_R2D_IPC_PROBE")
	if mode == "" {
		t.Skip("cross-UID harness")
	}
	uid, err := strconv.ParseUint(os.Getenv("CN_R2D_PEER_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	e := Endpoint{Path: "/fixture/socket/work.sock", PeerUID: uint32(uid)}
	if mode == "serve" {
		server, err := StartSigner(t.Context(), e, probeSigner{}.SignApprovedStep)
		if err != nil {
			t.Fatal(err)
		}
		t.Fatal(server.Wait())
	}
	client, err := NewSignerClient(e)
	if err != nil {
		t.Fatal(err)
	}
	var ref ports.ApprovedStepRef
	ref.Key.OrganizationID = ports.ID{6: 0x40, 8: 0x80, 15: 1}
	ref.Key.Step = 3
	ref.Key.HolderID = ref.Key.OrganizationID
	ref.Key.OperationID = ports.OperationID(ref.Key.OrganizationID)
	ref.Fence.Key, ref.Fence.Token = ref.Key, 9
	value, err := client.SignApprovedStep(t.Context(), ref)
	switch mode {
	case "allowed":
		if err != nil || string(ports.WirePayload(value).Bytes()) != "probe response" {
			t.Fatalf("valid peer failed: %v", err)
		}
		if _, err := client.SignApprovedStep(t.Context(), ports.ApprovedStepRef{}); err == nil {
			t.Fatal("invalid reference accepted")
		}
	case "wrong-client":
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unexpected disallowed client result: %v", err)
		}
	case "wrong-server":
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("unexpected disallowed server result: %v", err)
		}
	default:
		t.Fatal("invalid test mode")
	}
}

func TestProductSignerProbe(t *testing.T) {
	expect := os.Getenv("CN_R2I_SIGNER_PROBE")
	if expect == "" {
		t.Skip("product signer process harness")
	}
	uid, err := strconv.ParseUint(os.Getenv("CN_R2D_PEER_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	var ref ports.ApprovedStepRef
	file, err := os.Open("/fixture/reference.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := json.NewDecoder(file).Decode(&ref); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSignerClient(Endpoint{Path: "/sockets/work.sock", PeerUID: uint32(uid)})
	if err != nil {
		t.Fatal(err)
	}
	result, err := signer.SignApprovedStep(t.Context(), ref)
	switch expect {
	case "allow":
		if err != nil || len(ports.WirePayload(result).Bytes()) == 0 {
			t.Fatalf("current authority did not sign: %v", err)
		}
	case "deny":
		if !errors.Is(err, ErrDenied) || len(ports.WirePayload(result).Bytes()) != 0 {
			t.Fatalf("locked authority published an envelope: %v", err)
		}
	default:
		t.Fatal("invalid probe expectation")
	}
}
