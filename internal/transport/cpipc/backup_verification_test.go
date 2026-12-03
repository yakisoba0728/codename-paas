package cpipc

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestBackupUnverifiedReplyPreservesUnknownResult(t *testing.T) {
	link, peer := net.Pipe()
	defer func() { _ = link.Close(); _ = peer.Close() }()
	if err := link.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		if _, err := readFrame[request](peer); err != nil {
			done <- err
			return
		}
		done <- writeFrame(peer, reply{Status: "backup-unverified"})
	}()
	_, err := exchangeWithRequestLimit[ports.BackupArchiveResult](link, request{Method: backupArchiveCall}, maxBody)
	if !errors.Is(err, errcode.WORK002) {
		t.Fatalf("backup-unverified became %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
