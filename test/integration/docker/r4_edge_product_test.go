//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const (
	r4EdgeServer = "00000000-0000-4000-8000-000000000081"
	r4EdgeTarget = "00000000-0000-4000-8000-000000000082"
	r4EdgeAgent  = "00000000-0000-4000-8000-000000000083"
	r4EdgeRoute  = "00000000-0000-4000-8000-000000000084"
	r4EdgeHost   = "r4-product.example.test"
)

type r4Edge struct {
	workload, peer string
	listener       netip.AddrPort
	key            ed25519.PublicKey
}

func (f *r2Fixture) startR4Edge(lab testkit.DinDNode) r4Edge {
	f.t.Helper()
	host := must(client.New(client.FromEnv))
	f.t.Cleanup(func() { check(f.t, host.Close()) })
	network := lab.Name + "-net"
	settings := must(host.ContainerInspect(f.ctx, lab.Name, client.ContainerInspectOptions{})).Container.NetworkSettings
	address := settings.Networks[network].IPAddress
	peer := must(host.NetworkInspect(f.ctx, network, client.NetworkInspectOptions{})).Network.IPAM.Config[0].Gateway
	if !address.IsValid() || !peer.IsValid() {
		f.t.Fatal("the fixture workload network needs a host gateway")
	}

	root := filepath.Join(f.root, "r4-edge")
	check(f.t, os.MkdirAll(filepath.Join(root, "dynamic"), 0o755))
	ca, _ := pem.Decode([]byte(f.source(filepath.Join(f.root, "ca.pem"))))
	rootKey := ed25519.NewKeyFromSeed(must(os.ReadFile(filepath.Join(f.root, "private/node-ca.seed"))))
	now := time.Now().UTC().Truncate(time.Second)
	routePublic, routeKey, err := ed25519.GenerateKey(nil)
	check(f.t, err)
	rootCert := must(x509.ParseCertificate(ca.Bytes))
	tls := &x509.Certificate{SerialNumber: big.NewInt(44), DNSNames: []string{r4EdgeHost}, NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	f.write("r4-edge/tls.pem", r2PEM("CERTIFICATE", must(x509.CreateCertificate(nil, tls, rootCert, routePublic, rootKey))), 0o644)
	f.write("r4-edge/tls.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(routeKey))), 0o600)
	f.write("r4-edge/dynamic/tls.yml", []byte("tls:\n  certificates:\n    - certFile: /routes/tls.pem\n      keyFile: /routes/tls.key\n"), 0o644)

	if _, err := host.ImageInspect(f.ctx, edgeImage); err != nil {
		check(f.t, must(host.ImagePull(f.ctx, edgeImage, client.ImagePullOptions{})).Wait(f.ctx))
	}
	api, listener := r2Address(f.t), r2Address(f.t)
	edge := must(host.ContainerCreate(f.ctx, client.ContainerCreateOptions{
		Name: f.prefix + "-edge", Image: edgeImage, Config: &container.Config{Cmd: []string{
			"--api.insecure=true", "--entrypoints.traefik.address=" + api, "--entrypoints.websecure.address=" + listener,
			"--providers.file.directory=/routes/dynamic", "--providers.file.watch=true",
		}}, HostConfig: &container.HostConfig{
			NetworkMode: "host",
			Mounts:      []mount.Mount{{Type: mount.TypeBind, Source: root, Target: "/routes", ReadOnly: true}},
		},
	}))
	f.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 10*time.Second)
		defer cancel()
		if f.t.Failed() {
			logs, _ := execargv.RunProductFixtureDocker(ctx, "logs", f.prefix+"-edge")
			f.t.Logf("Traefik: %s", logs)
		}
		_, err := host.ContainerRemove(ctx, edge.ID, client.ContainerRemoveOptions{Force: true})
		check(f.t, err)
	})
	must(host.ContainerStart(f.ctx, edge.ID, client.ContainerStartOptions{}))

	public, private, err := ed25519.GenerateKey(nil)
	check(f.t, err)
	issuer := must(pki.New(ca.Bytes, rootKey))
	cert, _, err := issuer.Issue(ports.PeerIdentity{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
		AgentID: r2ID(r4EdgeAgent), TargetID: r2ID(r4EdgeTarget)}, 2, 1, [32]byte(public), now.Add(-time.Minute), now.Add(time.Hour))
	check(f.t, err)
	leaf := must(x509.ParseCertificates(cert.ChainDER))[0]
	f.write("r4-edge/node.pem", append(r2PEM("CERTIFICATE", leaf.Raw), r2PEM("CERTIFICATE", ca.Bytes)...), 0o600)
	f.write("r4-edge/node.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(private))), 0o600)
	f.seedR4Edge(address.String(), public, leaf, cert.ChainDER)
	key := sha256.Sum256(public)
	workKey := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	f.write("r4-edge/session.json", must(json.Marshal(r2Config{
		"installationId": r2Installation, "organizationId": r2Org, "agentId": r4EdgeAgent, "targetId": r4EdgeTarget,
		"enrollmentGeneration": 2, "trustGeneration": 1, "agentVersion": "0.3.0",
		"certificateFile": root + "/node.pem", "privateKeyFile": root + "/node.key",
		"gatewayCAFile": f.root + "/ca.pem", "gatewayCAFingerprint": f.caDigest.String(),
		"nodeKeyId": hex.EncodeToString(key[:]), "workKeyId": "work-test", "workPublicKey": hex.EncodeToString(workKey),
	})), 0o600)
	config := r2Config{"role": "edge", "runtime": "docker", "installationId": r2Installation, "targetId": r4EdgeTarget, "agentId": r4EdgeAgent,
		"journalPath": root + "/agent.db", "edge": r2Config{
			"directory": root, "listener": listener, "traefikApi": api, "entryPoint": "websecure", "acmeResolver": "fixture",
			"probeTimeoutSeconds": 8, "peerRanges": []r2Config{{"address": address.String(), "first": 32768, "last": 65535}},
		}}
	logFile := must(os.Create(filepath.Join(root, "agent.log")))
	process, wait, err := execargv.StartProductFixtureAgent(f.ctx, filepath.Join(f.root, "codename-agent"), "https://"+f.gateway,
		[]string{"CODENAME_AGENT_EDGE_SESSION_FILE=" + root + "/session.json",
			"CODENAME_AGENT_RUNTIME_CONFIG_JSON=" + string(must(json.Marshal(config))), "SSL_CERT_FILE=" + f.root + "/ca.pem"}, logFile)
	check(f.t, err)
	f.t.Cleanup(func() {
		_ = process.Signal(os.Interrupt)
		_ = wait()
		check(f.t, logFile.Close())
		if f.t.Failed() {
			f.t.Logf("edge agent: %s", f.source(filepath.Join(root, "agent.log")))
		}
	})
	f.t.Setenv("SSL_CERT_FILE", f.root+"/ca.pem")
	return r4Edge{workload: address.String(), peer: peer.String(), listener: netip.MustParseAddrPort(listener), key: public}
}

func (f *r2Fixture) seedR4Edge(address string, public ed25519.PublicKey, leaf *x509.Certificate, chain []byte) {
	f.t.Helper()
	f.sql("UPDATE servers SET private_address=$2 WHERE id=(SELECT server_id FROM targets WHERE id=$1)", r2Target, address)
	f.sql("INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'r4-edge','{edge}','byo')", r2Org, r4EdgeServer)
	f.sql("INSERT INTO targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)", r2Org, r4EdgeTarget, r4EdgeServer)
	f.sql(`INSERT INTO agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,'{edge}',sha256($4),$4,2,1,now())`, r2Org, r4EdgeAgent, r4EdgeTarget, []byte(public))
	f.sql("INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at) VALUES ($1,$2,$3,1,2,$4,$5,$6)",
		r2Org, r4EdgeAgent, leaf.SerialNumber.Bytes(), chain, leaf.NotBefore, leaf.NotAfter)
	f.sql("INSERT INTO agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key) VALUES ($1,$2,2,sha256($3),$3)",
		r2Org, r4EdgeAgent, []byte(public))
	f.sql("UPDATE placement_groups SET edge_server_id=$1 WHERE name='group-a'", r4EdgeServer)
	f.sql(`INSERT INTO placement_group_targets(org_id,group_id,target_id,runtime)
SELECT org_id,id,$1,'docker' FROM placement_groups WHERE name='group-a'`, r4EdgeTarget)
}

func (f *r2Fixture) seedR4EdgeRoute(application, route, host string) {
	f.t.Helper()
	f.sql(`WITH reserved AS (
    INSERT INTO host_reservations(host, installation_id, org_id, route_id, reservation_kind, reservation_generation)
    VALUES ($1,$2,$3,$4,'route',1)
)
INSERT INTO routes(org_id,project_id,environment_id,application_id,service_id,id,host,port_name,
    exposure_mode,dns_mode,routing_mode,selected_group_id)
SELECT org_id,project_id,environment_id,application_id,service_id,$4,$1,'http','edge','manual','single',group_id
FROM placements WHERE application_id=$5`, host, r2Installation, r2Org, route, application)
}

func (f *r2Fixture) approveR4Shift(operation string) {
	f.t.Helper()
	f.sql(`WITH advanced AS (
    UPDATE routes SET route_generation=route_generation+1 WHERE id=$2
    RETURNING org_id,id,route_generation
)
INSERT INTO approved_docker_route_shifts(org_id,operation_id,placement_id,route_id,route_generation)
SELECT advanced.org_id,$1,placement.id,advanced.id,advanced.route_generation
FROM advanced JOIN placements placement ON placement.application_id=$3`, operation, r4EdgeRoute, r2App)
}

func (f *r2Fixture) assertR4Shift(edge r4Edge, operation string, generation uint64) {
	f.t.Helper()
	var signed, signature, input []byte
	f.query(`SELECT r.report_signing_bytes
FROM work_receipts r JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE r.operation_id=$1 AND r.step_no=2 AND r.phase='Completed' AND r.result_code IS NULL`, &signed, operation)
	f.query(`SELECT r.report_signature FROM work_receipts r WHERE r.operation_id=$1 AND r.step_no=2 AND r.phase='Completed'`, &signature, operation)
	f.query(`SELECT canonical_input FROM step_signing_intents WHERE operation_id=$1 AND step_no=2`, &input, operation)
	receipt := must(agentwire.DecodeCommittedReceipt(signed, signature))
	route := must(agentwire.DecodeEnvelopeInput(input)).GetApplyRoute()
	if !ed25519.Verify(edge.key, signed, signature) || receipt.ObservedGeneration != generation || receipt.AgentId != r4EdgeAgent ||
		route.GetRouteId() != r4EdgeRoute || len(route.GetBackends()) != 1 || route.Backends[0].GetPrivateAddress() != edge.workload {
		f.t.Fatalf("incorrect edge confirmation: generation=%d agent=%s route=%v", receipt.ObservedGeneration, receipt.AgentId, route)
	}
	var observed uint64
	f.query("SELECT observed_generation FROM routes WHERE id=$1", &observed, r4EdgeRoute)
	if observed != generation {
		f.t.Fatalf("observed route generation = %d, want %d", observed, generation)
	}
	if status, _, err := probe.LocalTLSRoute(f.ctx, edge.listener, r4EdgeHost, ""); err != nil || status != 200 {
		f.t.Fatalf("the confirmed edge route did not serve the fixture: status=%d err=%v", status, err)
	}
}

func (f *r2Fixture) assertR4UnknownShift(edge r4Edge, operation, placement, serving string) {
	f.t.Helper()
	f.waitWithin(80*time.Second, "an unconfirmed edge Shift is held", func() bool {
		var state string
		f.query("SELECT phase::text || ':' || coalesce(reason,'') FROM operations WHERE id=$1", &state, operation)
		return state == "Held:result-unknown"
	})
	var signed, signature []byte
	var observed uint64
	var code string
	check(f.t, f.admin.QueryRow(f.ctx, `
SELECT report_signing_bytes,report_signature,observed_generation,result_code
FROM codename.work_receipts WHERE operation_id=$1 AND step_no=2 AND phase='ResultUnknown'
`, operation).Scan(&signed, &signature, &observed, &code))
	receipt := must(agentwire.DecodeCommittedReceipt(signed, signature))
	if !ed25519.Verify(edge.key, signed, signature) || !agentwire.ValidResultUnknown(receipt) ||
		receipt.Code != agentwire.ResultUnknownCode || code != receipt.Code || observed != 0 {
		f.t.Fatalf("incorrect result-unknown receipt: phase=%v signed=%s persisted=%s generation=%d",
			receipt.ReceiptPhase, receipt.Code, code, observed)
	}
	var active string
	f.query("SELECT active_revision_id::text FROM release_placement_states WHERE placement_id=$1", &active, placement)
	f.query("SELECT observed_generation FROM routes WHERE id=$1", &observed, r4EdgeRoute)
	var retired bool
	f.query("SELECT EXISTS (SELECT FROM step_signing_intents WHERE operation_id=$1 AND authorized_action='RetireRevision')", &retired, operation)
	if active != serving || observed != 5 || retired {
		f.t.Fatalf("unconfirmed Shift altered serving state: revision=%s observed=%d retirement=%t", active, observed, retired)
	}
	if status, _, err := probe.LocalTLSRoute(f.ctx, edge.listener, r4EdgeHost, ""); err != nil || status != 200 {
		f.t.Fatalf("the last confirmed route did not survive: status=%d err=%v", status, err)
	}
}
