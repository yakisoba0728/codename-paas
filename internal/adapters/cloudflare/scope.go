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
	path := c.accountPath() + "/tokens"
	if c.scope.UserToken {
		path = "/user/tokens"
	}
	var verify struct{ ID, Status string }
	if err := c.call(ctx, "GET", path+"/verify", nil, &verify); err != nil {
		return TokenScope{}, err
	}
	if !hexID(verify.ID) || verify.Status != "active" {
		return TokenScope{}, errcode.PROVIDER001
	}
	var details struct {
		ID, Status string
		Policies   []tokenPolicy
	}
	if err := c.call(ctx, "GET", path+"/"+verify.ID, nil, &details); err != nil {
		return TokenScope{}, err
	}
	if details.ID != verify.ID || details.Status != "active" {
		return TokenScope{}, errcode.PROVIDER001
	}
	return evaluatePolicies(details.Policies, resource, permissions)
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
	var zone struct {
		ID, Name string
		Account  struct{ ID string }
	}
	if err := c.call(ctx, "GET", c.zonePath(), nil, &zone); err != nil {
		return "", TokenScope{}, err
	}
	name, err := validate.DNSName(zone.Name)
	if err != nil || zone.ID != c.scope.ZoneID || zone.Account.ID != c.scope.AccountID {
		return "", TokenScope{}, errcode.PROVIDER001
	}
	report, err := c.checkToken(ctx, "com.cloudflare.api.account.zone."+c.scope.ZoneID, []string{"DNS Write", "DNS Edit"})
	return name, report, err
}
