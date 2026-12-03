//go:build linux

package buildkit

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/moby/moby/api/types/events"
	"golang.org/x/sys/unix"
)

func TestBuilderSelectsDockerReloadSignals(t *testing.T) {
	for _, test := range []struct {
		kind    events.Type
		action  events.Action
		network string
		want    bool
	}{
		{"daemon", "reload", "", true},
		{"daemon", "shutdown", "", false},
		{"network", "create", "builder-net", true},
		{"network", "connect", "builder-net", true},
		{"network", "disconnect", "builder-net", true},
		{"network", "destroy", "builder-net", true},
		{"network", "remove", "builder-net", true},
		{"network", "connect", "host", true},
		{"network", "disconnect", "host", true},
		{"container", "start", "builder-net", false},
	} {
		message := events.Message{Type: test.kind, Action: test.action, Actor: events.Actor{Attributes: map[string]string{"name": test.network}}}
		if got := dockerReloadEvent(message, map[string]bool{}); got != test.want {
			t.Errorf("%+v: reload=%t", test, got)
		}
	}
}

func TestBuilderDetectsNetfilterChangesAndLostCoverage(t *testing.T) {
	for _, test := range []struct {
		kind uint16
		want bool
		lost bool
	}{
		{unix.NFNL_SUBSYS_NFTABLES<<8 | 6, true, false}, // NFT_MSG_NEWRULE
		{unix.NFNL_SUBSYS_NFTABLES<<8 | 8, true, false}, // NFT_MSG_DELRULE
		{unix.NLMSG_NOOP, false, false},
		{unix.NLMSG_OVERRUN, false, true},
	} {
		packet := make([]byte, unix.NLMSG_HDRLEN)
		binary.NativeEndian.PutUint32(packet, unix.NLMSG_HDRLEN)
		binary.NativeEndian.PutUint16(packet[4:], test.kind)
		notified := false
		err := nftChanges(packet, func() { notified = true })
		if notified != test.want || errors.Is(err, unix.ENOBUFS) != test.lost {
			t.Errorf("nf_tables %d: notified=%t err=%v", test.kind, notified, err)
		}
	}
}

func TestBuilderIgnoresOnlyItsHostFirewallHelperAttachment(t *testing.T) {
	helpers := make(map[string]bool)
	dockerReloadEvent(events.Message{Type: "container", Action: "create",
		Actor: events.Actor{ID: "firewall-helper", Attributes: map[string]string{firewallHelperLabel: "true"}}}, helpers)
	attached := events.Message{Type: "network", Action: "connect",
		Actor: events.Actor{Attributes: map[string]string{"name": "host", "container": "firewall-helper"}}}
	if dockerReloadEvent(attached, helpers) {
		t.Fatal("자기 필터 조회가 재검증을 다시 트리거함")
	}
	attached.Actor.Attributes["container"] = "different-container"
	if !dockerReloadEvent(attached, helpers) {
		t.Fatal("다른 컨테이너의 호스트 네트워크 이벤트 유실")
	}
}
