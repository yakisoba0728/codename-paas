package cloudflare_test

import (
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestCloudflareRemoveIngressPreservesOtherHosts(t *testing.T) {
	const alternateHost = "other.example.test"
	const path = tunnelPath + "/configurations"
	const version = 3
	primary := cloudflare.IngressRoute{Host: appHost, Target: netip.MustParseAddrPort("10.10.0.2:8080"),
		HTTP01Target: netip.MustParseAddrPort("10.10.0.2:8081")}
	alternate := cloudflare.IngressRoute{Host: alternateHost, Target: netip.MustParseAddrPort("10.10.0.3:8080")}
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare"}
	kept := []jsonObject{{"hostname": alternateHost, "service": "http://10.10.0.3:8080"}, {"service": "http_status:404"}}
	active := append([]jsonObject{{"hostname": appHost, "service": "http://10.10.0.2:8080"}}, kept...)
	prepared := append([]jsonObject{{"hostname": appHost, "service": "http://10.10.0.2:8081",
		"path": `^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$`}}, active...)
	configuration := func(number int, rules []jsonObject) jsonObject {
		return jsonObject{"tunnel_id": tunnelID, "source": "cloudflare", "version": number,
			"config": jsonObject{"ingress": rules}}
	}
	for _, check := range []struct {
		name    string
		version int
		rules   []jsonObject
		write   bool
		want    error
	}{
		{"remove active host", version, active, true, nil},
		{"remove after challenge was prepared", version + 1, prepared, true, nil},
		{"already removed", version + 2, kept, false, nil},
		{"reject a later configuration", version + 3, prepared, false, errcode.TUN001},
	} {
		t.Run(check.name, func(t *testing.T) {
			steps := append(tunnelPolicy(), cf("GET", tunnelPath, remote), cf("GET", path, configuration(check.version, check.rules)))
			if check.write {
				write := cf("PUT", path, configuration(check.version+1, kept))
				write.check = func(request *http.Request) {
					var body struct {
						Config struct{ Ingress []jsonObject }
					}
					readJSON(t, request, &body)
					if !reflect.DeepEqual(body.Config.Ingress, kept) {
						t.Errorf("updated ingress = %v, want %v", body.Config.Ingress, kept)
					}
				}
				steps = append(steps, write)
			}
			adapter := newCloudflare(t, steps)
			tunnel, err := adapter.Tunnel(cloudflare.TunnelBinding{Group: group, Owner: owner, Ref: tunnelID,
				Routes: []cloudflare.IngressRoute{primary, alternate}}, cloudflare.Rotation{})
			if err != nil {
				t.Fatal(err)
			}
			err = tunnel.RemoveIngress(testkit.ProviderContext(t), tunnelID, ports.IngressIntent{
				Host: primary.Host, Target: primary.Target, HTTP01Target: primary.HTTP01Target, Version: version,
			})
			if !errors.Is(err, check.want) {
				t.Fatalf("remove ingress error = %v, want %v", err, check.want)
			}
		})
	}
}
