package agentwire

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	clusterBindingPrefix      = "kubernetes.gateway-binding.v1."
	clusterVerified           = "kubernetes.cluster-verified.v1"
	clusterUnverified         = "kubernetes.cluster-unverified.v1"
	ClusterVerificationMaxAge = 25 * time.Second
)

// GatewayBindingCapability names the exact Gateway binding tested by the connector.
// The signer includes this capability in its signed checkpoint only for an approved binding.
func GatewayBindingCapability(org, target work.ID, namespace, gatewayNamespace, gateway, listener string) string {
	if org == (work.ID{}) || target == (work.ID{}) || namespace == "" || gatewayNamespace == "" || gateway == "" || listener == "" {
		return ""
	}
	binding := strings.Join([]string{clusterBindingPrefix, org.String(), target.String(), namespace, gatewayNamespace, gateway, listener}, "\x00")
	digest := sha256.Sum256([]byte(binding))
	return clusterBindingPrefix + hex.EncodeToString(digest[:])
}

func IsGatewayBindingCapability(capability string) bool {
	value, ok := strings.CutPrefix(capability, clusterBindingPrefix)
	if !ok || len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func ClusterVerification(at time.Time, verified bool) *Observation {
	status := clusterUnverified
	if verified {
		status = clusterVerified
	}
	return &Observation{ObservedAt: Timestamp(at), Capabilities: []string{status}}
}

// ClusterVerificationStatus recognizes this observation separately from inventory and resource reports.
func ClusterVerificationStatus(report *Observation) (verified, found bool) {
	if len(report.GetCapabilities()) != 1 || len(report.GetResources()) != 0 || report.GetKubernetesInventory() != nil {
		return false, false
	}
	switch report.GetCapabilities()[0] {
	case clusterVerified:
		return true, true
	case clusterUnverified:
		return false, true
	default:
		return false, false
	}
}
