//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const (
	r4EdgeServer  = "00000000-0000-4000-8000-000000000081"
	r4EdgeTarget  = "00000000-0000-4000-8000-000000000082"
	r4EdgeAgent   = "00000000-0000-4000-8000-000000000083"
	r4EdgeRoute   = "00000000-0000-4000-8000-000000000084"
	r4EdgeHost    = "r4-product.example.test"
	r4AliasRoute  = "00000000-0000-4000-8000-000000000085"
	r4AliasHost   = "r4-alias.example.test"
	r4TunnelRoute = "00000000-0000-4000-8000-000000000086"
	r4TunnelHost  = "r4-tunnel.example.test"
)

type r4Edge struct {
	replace          func(string)
	workload, peer   string
	listener, tunnel netip.AddrPort
	key              ed25519.PublicKey
	ca               *x509.CertPool
}

func (f *r2Fixture) startR4Edge(lab testkit.DinDNode, configured bool) r4Edge {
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
	tls := &x509.Certificate{SerialNumber: big.NewInt(44), DNSNames: []string{r4EdgeHost, r4AliasHost}, NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	f.write("r4-edge/tls.pem", r2PEM("CERTIFICATE", must(x509.CreateCertificate(nil, tls, rootCert, routePublic, rootKey))), 0o644)
	f.write("r4-edge/tls.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(routeKey))), 0o600)
	f.write("r4-edge/dynamic/tls.yml", []byte("tls:\n  certificates:\n    - certFile: /routes/tls.pem\n      keyFile: /routes/tls.key\n"), 0o644)

	api, listener := f.startR4Traefik(host, root, "websecure")
	tunnelRoot := filepath.Join(f.root, "r4-tunnel")
	check(f.t, os.MkdirAll(filepath.Join(tunnelRoot, "dynamic"), 0o755))
	tunnelAPI, tunnelListener := f.startR4Traefik(host, tunnelRoot, "tunnel")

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
			"tunnel":              r2Config{"directory": tunnelRoot, "listener": tunnelListener, "traefikApi": tunnelAPI, "entryPoint": "tunnel"},
			"probeTimeoutSeconds": 8, "peerRanges": []r2Config{{"address": address.String(), "first": 32768, "last": 65535}},
		}}
	env := []string{"CODENAME_AGENT_EDGE_SESSION_FILE=" + root + "/session.json"}
	if configured {
		config["session"] = r2Config{
			"organizationId": r2Org, "enrollmentGeneration": 2, "trustGeneration": 1,
			"certificateFile": root + "/node.pem", "keyFile": root + "/node.key",
			"rootFile": f.root + "/ca.pem", "rootFingerprint": f.caDigest.String(),
			"cpKeyId": "work-test", "cpPublicKey": hex.EncodeToString(workKey), "keyId": hex.EncodeToString(key[:]), "version": "0.3.0",
		}
		env = nil
	}
	stop := f.runR4Edge(config, env, root, "agent.log")
	replace := func(agent string) {
		stop()
		public, private, err := ed25519.GenerateKey(nil)
		check(f.t, err)
		now := time.Now().UTC()
		cert, _, err := issuer.Issue(ports.PeerIdentity{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
			AgentID: r2ID(agent), TargetID: r2ID(r4EdgeTarget)}, 2, 1, [32]byte(public), now.Add(-time.Minute), now.Add(time.Hour))
		check(f.t, err)
		leaf := must(x509.ParseCertificates(cert.ChainDER))[0]
		f.sql("UPDATE agents SET revoked_at=now() WHERE id=$1", r4EdgeAgent)
		f.seedR4EdgeIdentity(agent, public, leaf, cert.ChainDER)
		f.write("r4-edge/replacement.pem", append(r2PEM("CERTIFICATE", leaf.Raw), r2PEM("CERTIFICATE", ca.Bytes)...), 0o600)
		f.write("r4-edge/replacement.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(private))), 0o600)
		key := sha256.Sum256(public)
		config["agentId"], config["journalPath"] = agent, root+"/replacement.db"
		config["session"] = r2Config{"organizationId": r2Org, "enrollmentGeneration": 2, "trustGeneration": 1,
			"certificateFile": root + "/replacement.pem", "keyFile": root + "/replacement.key",
			"rootFile": f.root + "/ca.pem", "rootFingerprint": f.caDigest.String(), "cpKeyId": "work-test",
			"cpPublicKey": hex.EncodeToString(workKey), "keyId": hex.EncodeToString(key[:]), "version": "0.3.0"}
		f.runR4Edge(config, nil, root, "replacement.log")
	}

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	return r4Edge{replace: replace, workload: address.String(), peer: peer.String(), listener: netip.MustParseAddrPort(listener),
		tunnel: netip.MustParseAddrPort(tunnelListener), key: public, ca: roots}
}

func (f *r2Fixture) runR4Edge(config r2Config, env []string, root, logName string) func() {
	f.t.Helper()
	env = append(env, "CODENAME_AGENT_RUNTIME_CONFIG_JSON="+string(must(json.Marshal(config))), "SSL_CERT_FILE="+f.root+"/ca.pem")
	logFile := must(os.Create(filepath.Join(root, logName)))
	process, wait, err := execargv.StartProductFixtureAgent(f.ctx, filepath.Join(f.root, "codename-agent"), "https://"+f.gateway, env, logFile)
	check(f.t, err)
	stop := sync.OnceFunc(func() {
		_ = process.Signal(os.Interrupt)
		_ = wait()
		check(f.t, logFile.Close())
		if f.t.Failed() {
			f.t.Logf("edge agent: %s", f.source(filepath.Join(root, logName)))
		}
	})
	f.t.Cleanup(stop)
	return stop
}

func (edge r4Edge) status(ctx context.Context, host string) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+edge.listener.String()+"/", nil)
	if err != nil {
		return 0, err
	}
	request.Host = host
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: edge.ca, ServerName: host, MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Second,
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	return response.StatusCode, response.Body.Close()
}

func (f *r2Fixture) startR4Traefik(host *client.Client, root, entryPoint string) (string, string) {
	f.t.Helper()
	name := f.prefix + "-" + entryPoint
	if _, err := host.ImageInspect(f.ctx, edgeImage); err != nil {
		check(f.t, must(host.ImagePull(f.ctx, edgeImage, client.ImagePullOptions{})).Wait(f.ctx))
	}
	api, listener := r2Address(f.t), r2Address(f.t)
	edge := must(host.ContainerCreate(f.ctx, client.ContainerCreateOptions{
		Name: name, Image: edgeImage, Config: &container.Config{Cmd: []string{
			"--api.insecure=true", "--entrypoints.traefik.address=" + api, "--entrypoints." + entryPoint + ".address=" + listener,
			"--providers.file.directory=/routes/dynamic", "--providers.file.watch=true", "--accesslog=true", "--accesslog.format=json",
		}}, HostConfig: &container.HostConfig{
			NetworkMode: "host",
			Mounts:      []mount.Mount{{Type: mount.TypeBind, Source: root, Target: "/routes", ReadOnly: true}},
		},
	}))
	f.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 10*time.Second)
		defer cancel()
		if f.t.Failed() {
			logs, _ := execargv.RunProductFixtureDocker(ctx, "logs", name)
			f.t.Logf("Traefik: %s", logs)
		}
		_, err := host.ContainerRemove(ctx, edge.ID, client.ContainerRemoveOptions{Force: true})
		check(f.t, err)
	})
	must(host.ContainerStart(f.ctx, edge.ID, client.ContainerStartOptions{}))

	return api, listener
}

func (f *r2Fixture) seedR4Edge(address string, public ed25519.PublicKey, leaf *x509.Certificate, chain []byte) {
	f.t.Helper()
	f.sql("UPDATE servers SET private_address=$2 WHERE id=(SELECT server_id FROM targets WHERE id=$1)", r2Target, address)
	f.sql("INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'r4-edge','{edge}','byo')", r2Org, r4EdgeServer)
	f.sql("INSERT INTO targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)", r2Org, r4EdgeTarget, r4EdgeServer)
	f.seedR4EdgeIdentity(r4EdgeAgent, public, leaf, chain)
	f.sql("UPDATE placement_groups SET edge_server_id=$1 WHERE name='group-a'", r4EdgeServer)
	f.sql(`INSERT INTO placement_group_targets(org_id,group_id,target_id,runtime)
SELECT org_id,id,$1,'docker' FROM placement_groups WHERE name='group-a'`, r4EdgeTarget)
}

func (f *r2Fixture) seedR4EdgeIdentity(agent string, public ed25519.PublicKey, leaf *x509.Certificate, chain []byte) {
	f.t.Helper()
	f.sql(`INSERT INTO agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,'{edge}',sha256($4),$4,2,1,now())`, r2Org, agent, r4EdgeTarget, []byte(public))
	f.sql("INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at) VALUES ($1,$2,$3,1,2,$4,$5,$6)",
		r2Org, agent, leaf.SerialNumber.Bytes(), chain, leaf.NotBefore, leaf.NotAfter)
	f.sql("INSERT INTO agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key) VALUES ($1,$2,2,sha256($3),$3)",
		r2Org, agent, []byte(public))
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

func (f *r2Fixture) seedR4Tunnel(route string) {
	f.t.Helper()
	f.sql(`WITH credential AS (
    INSERT INTO secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,gen_random_uuid(),'R4_PROVIDER','file')
    RETURNING org_id,id
), version AS (
    INSERT INTO secret_versions(org_id,secret_id,id,version_no,purpose)
    SELECT org_id,id,gen_random_uuid(),1,'provider-cloudflare' FROM credential RETURNING org_id,id
), account AS (
    INSERT INTO provider_accounts(org_id,id,name,provider_type,provider_account_id,credential_version_id)
    SELECT org_id,gen_random_uuid(),'r4-fixture','cloudflare','fixture',id FROM version RETURNING org_id,id
), tunnel AS (
    INSERT INTO tunnels(org_id,id,group_id,account_id,phase)
    SELECT r.org_id,gen_random_uuid(),r.selected_group_id,a.id,'Pending'
    FROM routes r JOIN account a USING (org_id) WHERE r.id=$2 RETURNING org_id,id,account_id
)
UPDATE routes r SET exposure_mode='tunnel', tunnel_id=t.id, account_id=t.account_id
FROM tunnel t WHERE r.org_id=t.org_id AND r.id=$2`, r2Org, route)
}

func (f *r2Fixture) connectR4Tunnel(route string) {
	f.t.Helper()
	f.sql(`UPDATE tunnels SET phase='Connected',remote_id=gen_random_uuid(),observed_generation=generation
WHERE id=(SELECT tunnel_id FROM routes WHERE id=$1)`, route)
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

func (f *r2Fixture) assertR4Shifts(edge r4Edge, operation string, generation uint64) {
	f.t.Helper()
	f.assertR4Shift(edge, operation, r4EdgeRoute, r4EdgeHost, 2, generation)
	f.assertR4Shift(edge, operation, r4AliasRoute, r4AliasHost, 5, generation)
	var ordered bool
	f.query(`SELECT (SELECT committed_at FROM work_receipts WHERE operation_id=$1 AND step_no=2 AND phase='Completed')
    <= (SELECT committed_at FROM work_receipts WHERE operation_id=$1 AND step_no=5 AND phase='Completed')
    AND NOT EXISTS (SELECT FROM step_signing_intents intent JOIN signed_envelopes signed USING (org_id,operation_id,step_no,sequence_no)
      WHERE intent.operation_id=$1 AND intent.authorized_action='RetireRevision' AND signed.signed_at <
        (SELECT committed_at FROM work_receipts WHERE operation_id=$1 AND step_no=5 AND phase='Completed'))`, &ordered, operation)
	if !ordered {
		f.t.Fatal("both edge confirmations must precede retirement")
	}
}

func (f *r2Fixture) assertR4Shift(edge r4Edge, operation, routeID, host string, step int, generation uint64) {
	f.t.Helper()
	var signed, signature, input []byte
	f.query(`SELECT r.report_signing_bytes
FROM work_receipts r JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE r.operation_id=$1 AND r.step_no=$2 AND r.phase='Completed' AND r.result_code IS NULL`, &signed, operation, step)
	f.query(`SELECT r.report_signature FROM work_receipts r WHERE r.operation_id=$1 AND r.step_no=$2 AND r.phase='Completed'`, &signature, operation, step)
	f.query(`SELECT canonical_input FROM step_signing_intents WHERE operation_id=$1 AND step_no=$2`, &input, operation, step)
	receipt := must(agentwire.DecodeCommittedReceipt(signed, signature))
	route := must(agentwire.DecodeEnvelopeInput(input)).GetApplyRoute()
	if !ed25519.Verify(edge.key, signed, signature) || receipt.ObservedGeneration != generation || receipt.AgentId != r4EdgeAgent || receipt.Step != uint32(step) ||
		route.GetRouteId() != routeID || len(route.GetBackends()) != 1 || route.Backends[0].GetPrivateAddress() != edge.workload {
		f.t.Fatalf("incorrect edge confirmation: generation=%d agent=%s route=%v", receipt.ObservedGeneration, receipt.AgentId, route)
	}
	var observed uint64
	f.query("SELECT observed_generation FROM routes WHERE id=$1", &observed, routeID)
	if observed != generation {
		f.t.Fatalf("observed route generation = %d, want %d", observed, generation)
	}
	if status, err := edge.status(f.ctx, host); err != nil || status != 200 {
		f.t.Fatalf("the confirmed edge route did not serve the fixture: status=%d err=%v", status, err)
	}
}

func (f *r2Fixture) assertR4UnknownShift(edge r4Edge, operation, placement, serving string) {
	f.t.Helper()
	var signed, signature []byte
	var observed uint64
	var code string
	f.waitWithin(80*time.Second, "an unconfirmed edge Shift is held with a signed receipt", func() bool {
		err := f.admin.QueryRow(f.ctx, `
SELECT r.report_signing_bytes,r.report_signature,r.observed_generation,r.result_code
FROM codename.work_receipts r JOIN codename.operations o ON (o.org_id,o.id)=(r.org_id,r.operation_id)
WHERE o.id=$1 AND o.phase='Held' AND o.reason='result-unknown' AND r.step_no=2 AND r.phase='ResultUnknown'
`, operation).Scan(&signed, &signature, &observed, &code)
		if errors.Is(err, pgx.ErrNoRows) {
			return false
		}
		check(f.t, err)
		return true
	})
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
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != 200 {
		f.t.Fatalf("the last confirmed route did not survive: status=%d err=%v", status, err)
	}
}

func (f *r2Fixture) assertR4DisconnectedTunnel(edge r4Edge, operation, app string, serving work.ID) {
	f.t.Helper()
	f.waitWithin(60*time.Second, "a disconnected tunnel after the first Shift is held", func() bool {
		var state string
		f.query("SELECT phase::text || ':' || coalesce(reason,'') FROM operations WHERE id=$1", &state, operation)
		return state == "Held:result-unknown"
	})
	f.assertR4Shift(edge, operation, r4EdgeRoute, r4EdgeHost, 2, 3)
	var signed, signature, input []byte
	check(f.t, f.admin.QueryRow(f.ctx, `
SELECT receipt.report_signing_bytes,receipt.report_signature,intent.canonical_input
FROM codename.work_receipts receipt JOIN codename.step_signing_intents intent USING (org_id,operation_id,step_no,sequence_no)
JOIN codename.signed_envelopes signer USING (org_id,operation_id,step_no,sequence_no)
WHERE receipt.operation_id=$1 AND receipt.step_no=5 AND receipt.phase='Rejected'`, operation).Scan(&signed, &signature, &input))
	receipt := must(agentwire.DecodeCommittedReceipt(signed, signature))
	route := must(agentwire.DecodeEnvelopeInput(input)).GetApplyRoute()
	if !ed25519.Verify(edge.key, signed, signature) || receipt.Code != "E-ROUTE-002" ||
		route.GetRouteId() != r4TunnelRoute || route.GetProfile() != agentv1.RouteProfile_ROUTE_PROFILE_TUNNEL {
		f.t.Fatalf("unexpected tunnel shift: receipt code=%s profile=%v", receipt.Code, route.GetProfile())
	}
	var unchanged bool
	f.query(`SELECT (SELECT observed_generation=0 FROM routes WHERE id=$3)
    AND NOT EXISTS (SELECT FROM step_signing_intents WHERE operation_id=$1 AND authorized_action='RetireRevision')
    AND (SELECT active_revision_id::text FROM release_placement_states state JOIN placements p
      ON (p.org_id,p.id)=(state.org_id,state.placement_id) WHERE p.application_id=$2)=$4`,
		&unchanged, operation, app, r4TunnelRoute, serving.String())
	if !unchanged {
		f.t.Fatal("failed public confirmation advanced the tunnel or retired the prior revision")
	}
	logs := must(execargv.RunProductFixtureDocker(f.ctx, "logs", f.prefix+"-tunnel"))
	if !slices.ContainsFunc(strings.Split(string(logs), "\n"), func(line string) bool {
		var request struct {
			RequestHost      string
			DownstreamStatus int
		}
		return json.Unmarshal([]byte(line), &request) == nil && request.RequestHost == r4TunnelHost && request.DownstreamStatus == 200
	}) {
		f.t.Fatal("the tunnel renderer never confirmed the candidate on its local listener")
	}
	if status, _, err := probe.LocalRoute(f.ctx, edge.tunnel, r4TunnelHost, ""); err != nil || status != 404 {
		f.t.Fatalf("the unconfirmed tunnel route remained published: status=%d err=%v", status, err)
	}
}

func (f *r2Fixture) assertR4RouteObservation(edge r4Edge, operation, route string, generation uint64) string {
	f.t.Helper()
	f.waitWithin(20*time.Second, "the worker records the signed route observation", func() bool {
		var recorded bool
		f.query(`SELECT EXISTS (SELECT FROM resource_observations WHERE agent_id=$1
  AND observation->>'resource_id'=$2 AND observation->>'applied_operation_id'=$3
  AND (observation->>'route_generation')::bigint=$4)`, &recorded, r4EdgeAgent, route, operation, generation)
		return recorded
	})
	var signed, signature []byte
	check(f.t, f.admin.QueryRow(f.ctx, `
SELECT report_signing_bytes,report_signature FROM codename.resource_observations
WHERE agent_id=$1 AND target_id=$2 AND observation->>'resource_id'=$3`, r4EdgeAgent, r4EdgeTarget, route).Scan(&signed, &signature))
	report := must(agentwire.DecodeCommittedObservation(signed, signature))
	seen := must(agentwire.ParseResourceObservation(report, time.Now()))
	if !ed25519.Verify(edge.key, signed, signature) || seen.Agent != r2ID(r4EdgeAgent) || seen.Route == nil ||
		seen.Resource != r2ID(route) || seen.Generation != work.Generation(generation) || seen.Route.OperationID != r2ID(operation) {
		f.t.Fatal("the persisted edge observation did not bind the applied work and node signature")
	}
	return seen.Session.String()
}

func (f *r2Fixture) assertR4RouteTransitionBinding(edge r4Edge, operation, revision, placement string) {
	f.t.Helper()
	var input, signed, signature []byte
	check(f.t, f.admin.QueryRow(f.ctx, `
SELECT i.canonical_input,o.report_signing_bytes,o.report_signature
FROM codename.step_signing_intents i
JOIN codename.signed_envelopes s USING (org_id,operation_id,step_no,sequence_no)
JOIN codename.resource_observations o ON (o.org_id,o.target_id,o.agent_id)=(i.org_id,i.target_id,i.agent_id)
 AND o.observation->>'resource_id'=i.resource_id::text
WHERE i.operation_id=$1 AND i.resource_id=$2 AND i.authorized_action='ApplyRoute'`, operation, r4EdgeRoute).
		Scan(&input, &signed, &signature))
	action := new(agentwire.WorkInput)
	check(f.t, agentwire.Decode(input, action))
	endpoints := action.GetApplyRoute().GetBackends()
	if len(endpoints) != 1 || endpoints[0].GetRevisionId() != revision || endpoints[0].GetPlacementId() != placement ||
		endpoints[0].GetWorkloadTargetId() != r2Target {
		f.t.Fatal("the signed edge work does not bind the approved workload")
	}
	if !ed25519.Verify(edge.key, signed, signature) {
		f.t.Fatal("the edge observation is missing a valid node signature")
	}
	observation := must(agentwire.DecodeCommittedObservation(signed, signature))
	bound := observation.GetResources()[0].GetRouteTransitionEvidence()
	backends := bound.GetBackends()
	if len(backends) != 1 || backends[0].GetBackendId() != endpoints[0].GetUid() ||
		backends[0].GetPrivateAddress() != endpoints[0].GetPrivateAddress() || backends[0].GetPort() != endpoints[0].GetPort() ||
		backends[0].GetRevisionId() != revision || backends[0].GetPlacementId() != placement || backends[0].GetWorkloadTargetId() != r2Target {
		f.t.Fatal("the edge report does not match the bound backend loaded by Traefik")
	}
}
