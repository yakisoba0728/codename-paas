//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/test/fixtures/websocket"
)

// k3sRouteCertificate is the Secret the Gateway listener names. The disposable profile's cert-manager issues it from
// the operator's Certificate of the same name.
const k3sRouteCertificate = "r3b-tls"

// assertCertManagerRoute ties the certificate the Gateway serves on the product route to its cert-manager issuance: the
// served leaf verifies for the route host, it is the Secret's certificate that cert-manager wrote for the Certificate,
// and an approved, Ready CertificateRequest of that Certificate carries the same certificate. A WebSocket upgrade then
// echoes a frame through that TLS session to the serving Pod. It returns the leaf.
func (lab *k3sLab) assertCertManagerRoute() *x509.Certificate {
	lab.t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(os.Getenv("R3B_CA"))) {
		lab.t.Fatal("the disposable Gateway CA is missing")
	}
	config := &tls.Config{ServerName: s3GatewayHostname, RootCAs: roots, MinVersion: tls.VersionTLS12}
	address := net.JoinHostPort("127.0.0.1", os.Getenv("R3B_PORT"))
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: config.Clone()}
	defer transport.CloseIdleConnections()
	req := must(http.NewRequestWithContext(lab.ctx, http.MethodGet, "https://"+address+"/", nil))
	req.Host = s3GatewayHostname
	res := must((&http.Client{Transport: transport, Timeout: 2 * time.Second}).Do(req))
	check(lab.t, res.Body.Close())
	leaf := res.TLS.PeerCertificates[0]
	check(lab.t, leaf.VerifyHostname(s3GatewayHostname))

	secret := must(lab.admin.CoreV1().Secrets(lab.gateway).Get(lab.ctx, k3sRouteCertificate, meta.GetOptions{}))
	if secret.Annotations["cert-manager.io/certificate-name"] != k3sRouteCertificate || secret.Annotations["cert-manager.io/issuer-name"] == "" {
		lab.t.Fatalf("the Gateway Secret was not written by cert-manager for Certificate %s: %v", k3sRouteCertificate, secret.Annotations)
	}
	if !samePEMCertificate(secret.Data["tls.crt"], leaf) {
		lab.t.Fatal("the Gateway serves a certificate other than the one cert-manager stored for the route")
	}
	certificate := lab.certManagerObject("certificates/" + k3sRouteCertificate)
	if !certManagerReady(certificate.Status.Conditions, false) || certificate.Spec.SecretName != k3sRouteCertificate ||
		!strings.Contains(strings.Join(certificate.Spec.DNSNames, ","), s3GatewayHostname) {
		lab.t.Fatalf("the cert-manager Certificate is not Ready for the route host: %+v", certificate)
	}
	var requests struct {
		Items []certManagerResource `json:"items"`
	}
	check(lab.t, json.Unmarshal(lab.certManagerRaw("certificaterequests"), &requests))
	issued := 0
	for _, request := range requests.Items {
		if request.Metadata.Annotations["cert-manager.io/certificate-name"] == k3sRouteCertificate &&
			certManagerReady(request.Status.Conditions, true) && samePEMCertificate(request.Status.Certificate, leaf) {
			issued++
		}
	}
	if issued != 1 {
		lab.t.Fatalf("%d approved and Ready CertificateRequests issued the served certificate", issued)
	}
	lab.assertGatewayWebSocket(config, address)
	return leaf
}

type certManagerResource struct {
	Metadata struct {
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		SecretName string   `json:"secretName"`
		DNSNames   []string `json:"dnsNames"`
	} `json:"spec"`
	Status struct {
		Conditions  []meta.Condition `json:"conditions"`
		Certificate []byte           `json:"certificate"`
	} `json:"status"`
}

func (lab *k3sLab) certManagerRaw(resource string) []byte {
	lab.t.Helper()
	return must(lab.admin.Discovery().RESTClient().Get().
		AbsPath("/apis/cert-manager.io/v1/namespaces", lab.gateway, resource).DoRaw(lab.ctx))
}

func (lab *k3sLab) certManagerObject(resource string) certManagerResource {
	lab.t.Helper()
	var object certManagerResource
	check(lab.t, json.Unmarshal(lab.certManagerRaw(resource), &object))
	return object
}

func certManagerReady(conditions []meta.Condition, approved bool) bool {
	ready, approval := false, !approved
	for _, condition := range conditions {
		switch {
		case condition.Type == "Ready":
			ready = condition.Status == meta.ConditionTrue
		case condition.Type == "Approved":
			approval = condition.Status == meta.ConditionTrue
		case condition.Type == "Denied" || condition.Type == "InvalidRequest":
			if condition.Status == meta.ConditionTrue {
				return false
			}
		}
	}
	return ready && approval
}

func samePEMCertificate(data []byte, leaf *x509.Certificate) bool {
	block, _ := pem.Decode(data)
	return block != nil && block.Type == "CERTIFICATE" && bytes.Equal(block.Bytes, leaf.Raw)
}

// assertGatewayWebSocket upgrades through the Gateway's TLS listener to the whoami echo endpoint of the serving Pod.
func (lab *k3sLab) assertGatewayWebSocket(config *tls.Config, address string) {
	lab.t.Helper()
	ctx, cancel := context.WithTimeout(lab.ctx, 10*time.Second)
	defer cancel()
	req := must(http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address+"/echo", nil))
	req.Host = s3GatewayHostname
	key := websocket.NewKey()
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	transport := &http.Transport{TLSClientConfig: config.Clone()}
	defer transport.CloseIdleConnections()
	res, err := (&http.Client{Transport: transport}).Do(req)
	check(lab.t, err)
	defer func() { _ = res.Body.Close() }()
	stream, ok := res.Body.(io.ReadWriteCloser)
	if !ok || res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Sec-WebSocket-Accept") != websocket.AcceptKey(key) {
		lab.t.Fatalf("the Gateway did not upgrade the route to WebSocket: HTTP %d", res.StatusCode)
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	const message = "codename-k3s-websocket"
	check(lab.t, websocket.WriteText(stream, message, true))
	answer, err := websocket.ReadText(stream, false)
	check(lab.t, err)
	if answer != message {
		lab.t.Fatal("the serving Pod did not echo the WebSocket frame through the Gateway TLS")
	}
}
