package buildkit

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestBuilderDetectsNetfilterChangesAndLostCoverage(t *testing.T) {
	// The wire values are written out so that the test does not follow the
	// constants the reader uses: nlmsghdr is 16 bytes, NLMSG_NOOP is 1,
	// NLMSG_ERROR is 2, NLMSG_OVERRUN is 4 and nf_tables is netfilter subsystem 10.
	const header, nftables = 16, 10 << 8
	for _, test := range []struct {
		kind uint16
		want bool
		lost bool
	}{
		{nftables | 6, true, false}, // NFT_MSG_NEWRULE
		{nftables | 8, true, false}, // NFT_MSG_DELRULE
		{1, false, false},
		{2, false, true},
		{4, false, true},
	} {
		packet := make([]byte, header)
		binary.NativeEndian.PutUint32(packet, header)
		binary.NativeEndian.PutUint16(packet[4:], test.kind)
		notified := false
		err := nftChanges(packet, func() { notified = true })
		if notified != test.want || errors.Is(err, errNetfilterOverrun) != test.lost || (err != nil) != test.lost {
			t.Errorf("nf_tables %d: notified=%t err=%v", test.kind, notified, err)
		}
	}
}

func TestKernelNetfilterTruncationInvalidatesCoverage(t *testing.T) {
	const msgTrunc = 0x20 // Linux MSG_TRUNC.
	notify := func() { t.Error("truncated packet triggered a successful reload") }
	if err := netfilterPacket(msgTrunc, nil, notify); !errors.Is(err, errNetfilterOverrun) {
		t.Fatalf("truncated kernel packet = %v", err)
	}
}
