package cloudflare_test

import (
	"errors"
	"maps"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	accountPolicyResource = "com.cloudflare.api.account." + accountID
	zonePolicyResource    = "com.cloudflare.api.account.zone." + zoneID
	accountTunnelList     = tunnelsPath + "?is_deleted=false&per_page=1"
)

func tokenPolicy(effect, resource, selection string, permissions ...string) jsonObject {
	groups := make([]jsonObject, 0, len(permissions))
	for _, permission := range permissions {
		groups = append(groups, jsonObject{"name": permission})
	}
	return jsonObject{"effect": effect, "resources": jsonObject{resource: selection}, "permission_groups": groups}
}

func tokenPolicyProof(path string, policies ...jsonObject) []exchange {
	return []exchange{
		cf("GET", path+"/verify", jsonObject{"id": tokenID, "status": "active"}),
		cf("GET", path+"/"+tokenID, jsonObject{"id": tokenID, "status": "active", "policies": policies}),
	}
}

func TestVerifyAccountScopeChecksTunnelAndOwnedZone(t *testing.T) {
	steps := append(tokenPolicyProof(api+"/user/tokens",
		tokenPolicy("allow", accountPolicyResource, "*", "Cloudflare Tunnel Write", "Account API Tokens Read"),
		tokenPolicy("allow", zonePolicyResource, "*", "DNS Write"),
	),
		cf("GET", accountTunnelList, []jsonObject{{"id": tunnelID, "account_tag": accountID}}),
		cf("GET", zonePath, jsonObject{"id": zoneID, "name": "example.test", "account": jsonObject{"id": accountID}}),
	)
	client, err := cloudflare.New(replay(t, steps), cloudflare.Scope{
		InstallationID: installation, Account: account, AccountID: accountID, UserToken: true,
	}, testkit.SyntheticSecret(t, canary))
	if err != nil {
		t.Fatal(err)
	}
	zones, err := client.VerifyAccountScope(testkit.ProviderContext(t), []string{zoneID})
	if want := map[string]string{zoneID: "example.test"}; err != nil || !maps.Equal(zones, want) {
		t.Fatalf("verified zones = %v, want %v, error=%v", zones, want, err)
	}
}

func TestVerifyAccountScopeRejectsUnapprovedPolicy(t *testing.T) {
	for _, check := range []struct {
		name    string
		policy  jsonObject
		zoneIDs []string
	}{
		{"denied zone", tokenPolicy("deny", zonePolicyResource, "*", "DNS Write"), []string{zoneID}},
		{"missing permission", tokenPolicy("allow", zonePolicyResource, "*"), []string{zoneID}},
		{"unconfirmed resource scope", tokenPolicy("allow", zonePolicyResource, "partial", "DNS Write"), []string{zoneID}},
		{"unapproved zone permission", tokenPolicy("allow", zonePolicyResource, "*", "DNS Write", "Zone Settings Edit"), []string{zoneID}},
		{"unapproved account permission", tokenPolicy("allow", accountPolicyResource, "*", "Account Settings Edit"), nil},
		{"token reader cannot manage tunnels", tokenPolicy("allow", accountPolicyResource, "*", "Account API Tokens Read"), nil},
		{"zone not requested", tokenPolicy("allow", zonePolicyResource, "*", "DNS Write"), nil},
	} {
		t.Run(check.name, func(t *testing.T) {
			client := newCloudflare(t, tokenPolicyProof(accountPath+"/tokens", check.policy))
			zones, err := client.VerifyAccountScope(testkit.ProviderContext(t), check.zoneIDs)
			if !errors.Is(err, errcode.PROVIDER001) || zones != nil {
				t.Fatalf("verified zones = %v, error=%v, want policy denial", zones, err)
			}
		})
	}
}

func TestVerifyAccountScopeRejectsUnexpectedProviderAccount(t *testing.T) {
	const foreignAccount = "10300000000000000000000000000009"
	for _, check := range []struct {
		name   string
		policy jsonObject
		zone   []string
		remote exchange
	}{
		{"tunnel", tokenPolicy("allow", accountPolicyResource, "*", "Cloudflare Tunnel Write"), nil,
			cf("GET", accountTunnelList, []jsonObject{{"id": tunnelID, "account_tag": foreignAccount}})},
		{"zone", tokenPolicy("allow", zonePolicyResource, "*", "DNS Edit"), []string{zoneID},
			cf("GET", zonePath, jsonObject{"id": zoneID, "name": "example.test", "account": jsonObject{"id": foreignAccount}})},
	} {
		t.Run(check.name, func(t *testing.T) {
			client := newCloudflare(t, append(tokenPolicyProof(accountPath+"/tokens", check.policy), check.remote))
			zones, err := client.VerifyAccountScope(testkit.ProviderContext(t), check.zone)
			if !errors.Is(err, errcode.PROVIDER001) || zones != nil {
				t.Fatalf("verified zones = %v, error=%v, want account denial", zones, err)
			}
		})
	}
}

func TestVerifyAccountScopeRequiresTheVerifiedActiveToken(t *testing.T) {
	const path = accountPath + "/tokens"
	issued := cf("GET", path+"/verify", jsonObject{"id": tokenID, "status": "active"})
	for _, check := range []struct {
		name  string
		steps []exchange
	}{
		{"inactive token", []exchange{cf("GET", path+"/verify", jsonObject{"id": tokenID, "status": "expired"})}},
		{"different token details", []exchange{issued, cf("GET", path+"/"+tokenID,
			jsonObject{"id": zoneID, "status": "active", "policies": []jsonObject{tokenPolicy("allow", zonePolicyResource, "*", "DNS Write")}})}},
	} {
		t.Run(check.name, func(t *testing.T) {
			client := newCloudflare(t, check.steps)
			zones, err := client.VerifyAccountScope(testkit.ProviderContext(t), []string{zoneID})
			if !errors.Is(err, errcode.PROVIDER001) || zones != nil {
				t.Fatalf("verified zones = %v, error=%v, want token denial", zones, err)
			}
		})
	}
}
