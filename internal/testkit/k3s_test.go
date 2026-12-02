//go:build integration

package testkit

import (
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	auth "k8s.io/api/authentication/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func TestK3sScopedFixtureCredential(t *testing.T) {
	adminToken, serviceToken := rand.Text(), rand.Text()
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1/namespaces/cn-r3b-fixture/serviceaccounts/connector/token" ||
			request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+adminToken {
			response.WriteHeader(http.StatusForbidden)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(response).Encode(auth.TokenRequest{
			TypeMeta: meta.TypeMeta{APIVersion: auth.SchemeGroupVersion.String(), Kind: "TokenRequest"},
			Status:   auth.TokenRequestStatus{Token: serviceToken},
		}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	path := writeK3sFixtureConfig(t, clientapi.Cluster{Server: server.URL, CertificateAuthorityData: ca}, adminToken)
	config, admin, err := OpenK3s(path)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := K3sServiceAccount(t.Context(), admin, config, "cn-r3b-fixture", "connector")
	if err != nil {
		t.Fatal(err)
	}
	if scoped.BearerToken != serviceToken || config.BearerToken != adminToken || scoped.Insecure ||
		string(scoped.CAData) != string(ca) || scoped.Host != server.URL {
		t.Fatal("fixture configuration did not preserve trust and replace admin credentials")
	}
}

func TestOpenK3sRejectsUnverifiedAccess(t *testing.T) {
	for _, cluster := range []clientapi.Cluster{
		{Server: "http://127.0.0.1:6443", CertificateAuthorityData: []byte("fixture-ca")},
		{Server: "https://127.0.0.1:6443", InsecureSkipTLSVerify: true},
		{Server: "https://127.0.0.1:6443"},
	} {
		if _, _, err := OpenK3s(writeK3sFixtureConfig(t, cluster, "")); err == nil {
			t.Fatal("unverified fixture configuration accepted")
		}
	}
	if _, _, err := OpenK3s(""); err == nil {
		t.Fatal("implicit kubeconfig accepted")
	}
}

func writeK3sFixtureConfig(t *testing.T, cluster clientapi.Cluster, credential string) string {
	t.Helper()
	config := clientapi.Config{
		Clusters:       map[string]*clientapi.Cluster{"fixture": &cluster},
		AuthInfos:      map[string]*clientapi.AuthInfo{"operator": {Token: credential}},
		Contexts:       map[string]*clientapi.Context{"fixture": {Cluster: "fixture", AuthInfo: "operator"}},
		CurrentContext: "fixture",
	}
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(config, path); err != nil {
		t.Fatal(err)
	}
	return path
}
