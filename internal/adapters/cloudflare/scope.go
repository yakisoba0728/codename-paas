package cloudflare

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
)

type TokenScope struct {
	Excess      bool
	Unconfirmed bool
}

type tokenPolicy struct {
	Effect string `json:"effect"`
	Groups []struct {
		Name string `json:"name"`
	} `json:"permission_groups"`
	Resources map[string]json.RawMessage `json:"resources"`
}

func (c *Client) checkToken(ctx context.Context, resource string, permissions []string) (TokenScope, error) {
	policies, err := c.tokenPolicies(ctx)
	if err != nil {
		return TokenScope{}, err
	}
	return evaluatePolicies(policies, resource, permissions)
}

func (c *Client) tokenPolicies(ctx context.Context) ([]tokenPolicy, error) {
	path := c.accountPath() + "/tokens"
	if c.scope.UserToken {
		path = "/user/tokens"
	}
	var verify struct{ ID, Status string }
	if err := c.call(ctx, "GET", path+"/verify", nil, &verify); err != nil {
		return nil, err
	}
	if !hexID(verify.ID) || verify.Status != "active" {
		return nil, errcode.PROVIDER001
	}
	var details struct {
		ID, Status string
		Policies   []tokenPolicy
	}
	if err := c.call(ctx, "GET", path+"/"+verify.ID, nil, &details); err != nil {
		return nil, err
	}
	if details.ID != verify.ID || details.Status != "active" {
		return nil, errcode.PROVIDER001
	}
	return details.Policies, nil
}

func evaluatePolicies(policies []tokenPolicy, resource string, permissions []string) (TokenScope, error) {
	var report TokenScope
	allowed := false
	for _, policy := range policies {
		if policy.Effect != "allow" {
			return TokenScope{Unconfirmed: true}, errcode.PROVIDER001
		}
		exact := string(policy.Resources[resource]) == `"*"`
		report.Excess = report.Excess || !exact || len(policy.Resources) > 1
		for _, group := range policy.Groups {
			required := slices.Contains(permissions, group.Name)
			allowed = allowed || (required && exact)
			report.Excess = report.Excess || !required
		}
	}
	if !allowed {
		report.Unconfirmed = true
		return report, errcode.PROVIDER001
	}
	return report, nil
}

func (c *Client) checkZone(ctx context.Context) (string, TokenScope, error) {
	name, err := c.readZone(ctx)
	if err != nil {
		return "", TokenScope{}, err
	}
	report, err := c.checkToken(ctx, "com.cloudflare.api.account.zone."+c.scope.ZoneID, zonePermissions)
	return name, report, err
}

var zonePermissions = []string{"DNS Write", "DNS Edit"}

func (c *Client) readZone(ctx context.Context) (string, error) {
	var zone struct {
		ID, Name string
		Account  struct{ ID string }
	}
	if err := c.call(ctx, "GET", c.zonePath(), nil, &zone); err != nil {
		return "", err
	}
	name, err := validate.DNSName(zone.Name)
	if err != nil || zone.ID != c.scope.ZoneID || zone.Account.ID != c.scope.AccountID {
		return "", errcode.PROVIDER001
	}
	return name, nil
}

// VerifyAccountScope checks the token policy and each requested zone's account.
func (c *Client) VerifyAccountScope(ctx context.Context, zoneIDs []string) (map[string]string, error) {
	requested := make(map[string]bool, len(zoneIDs))
	for _, id := range zoneIDs {
		if !hexID(id) {
			return nil, errcode.PROVIDER001
		}
		requested["com.cloudflare.api.account.zone."+id] = true
	}
	policies, err := c.tokenPolicies(ctx)
	if err != nil {
		return nil, err
	}
	tunnel, allowed := exactAccountPolicies(policies, "com.cloudflare.api.account."+c.scope.AccountID, requested)
	if !allowed {
		return nil, errcode.PROVIDER001
	}
	if tunnel {
		if err := c.checkTunnelAccount(ctx); err != nil {
			return nil, err
		}
	}
	return c.readOwnedZones(ctx, zoneIDs)
}

func exactAccountPolicies(policies []tokenPolicy, account string, requested map[string]bool) (bool, bool) {
	zones := make(map[string]bool, len(requested))
	var tunnel bool
	for _, policy := range policies {
		if policy.Effect != "allow" || len(policy.Resources) == 0 || len(policy.Groups) == 0 {
			return false, false
		}
		for resource, value := range policy.Resources {
			if string(value) != `"*"` {
				return false, false
			}
			switch {
			case resource == account:
				hasTunnel, valid := accountPermissions(policy)
				if !valid {
					return false, false
				}
				tunnel = tunnel || hasTunnel
			case requested[resource] && hasOnlyPermissions(policy, zonePermissions):
				zones[resource] = true
			default:
				return false, false
			}
		}
	}
	return tunnel, len(zones) == len(requested) && (tunnel || len(zones) > 0)
}

func accountPermissions(policy tokenPolicy) (bool, bool) {
	var tunnel bool
	for _, group := range policy.Groups {
		switch {
		case slices.Contains(tunnelPermissions, group.Name):
			tunnel = true
		case group.Name != "Account API Tokens Read":
			return false, false
		}
	}
	return tunnel, true
}

func hasOnlyPermissions(policy tokenPolicy, required []string) bool {
	for _, group := range policy.Groups {
		if !slices.Contains(required, group.Name) {
			return false
		}
	}
	return true
}

func (c *Client) readOwnedZones(ctx context.Context, ids []string) (map[string]string, error) {
	zones := make(map[string]string, len(ids))
	for _, id := range ids {
		zone := *c
		zone.scope.ZoneID = id
		name, err := zone.readZone(ctx)
		if err != nil {
			return nil, err
		}
		zones[id] = name
	}
	return zones, nil
}
