package plans

import (
	"testing"

	"github.com/codename-dev/codename/internal/model"
)

func TestConfigurationActionKeepsExternalWorkOutOfTheTenantTransaction(t *testing.T) {
	for _, test := range []struct {
		action model.Action
		local  bool
		edge   bool
	}{
		{"planNotificationSet", true, true},
		{"planProviderAccountConnect", false, true},
		{"planRouteSet", false, true},
		{"planRouteDelete", false, true},
		{"planTunnelConnect", false, true},
		{"planTunnelRotate", false, true},
		{"planTunnelDelete", false, true},
		{"planSpecApply", true, true},
		{"planImportBundle", true, true},
		{"planNotificationTest", false, true},
		{"planAppDeploy", false, false},
	} {
		if local, edge := LocalConfiguration(test.action), EdgeConfiguration(test.action); local != test.local || edge != test.edge {
			t.Errorf("%s classification = local %t, edge %t; want local %t, edge %t", test.action, local, edge, test.local, test.edge)
		}
	}
}
