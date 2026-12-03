"""Probe the pinned responder through a disposable k3s Gateway or Ingress."""

import json
import os
from pathlib import Path
import ssl
import sys
import time

from performance import EdgeHTTPS
from process import check, output
from revision_image import BUILD_ID, REPO, image_pins
from runtime_observation import observe

HOST = "route.r3b.test"
NAME = "r6c-perf-fixture"


def main(profile, namespace, edge_namespace, port, cafile):
    check(os.environ.get("R3B_DISPOSABLE_PROFILE") == "1", "일회용 k3s 프로필이 필요")
    kubeconfig = os.environ["KUBECONFIG"]
    kube = ["kubectl", "--kubeconfig", kubeconfig, "-n", namespace, "--request-timeout=5s"]
    digest = image_pins()[BUILD_ID]
    labels = {"performance-fixture": NAME}
    selector = {"matchLabels": labels}
    pod = {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "responder", "image": REPO + "@" + digest, "imagePullPolicy": "Never",
            "env": [{"name": "FIXTURE_MARKER", "value": "k3s"}], "ports": [{"containerPort": 8080}],
            "readinessProbe": {"httpGet": {"port": 8080, "path": "/ready"}, "periodSeconds": 1},
            "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        }],
    }
    objects = [
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": NAME}, "spec": {
            "selector": selector, "template": {"metadata": {"labels": labels}, "spec": pod},
        }},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": NAME}, "spec": {
            "selector": labels, "ports": [{"port": 8080}],
        }},
    ]
    if profile == "gateway":
        route = {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "spec": {
            "hostnames": [HOST], "parentRefs": [{"name": "r3b-gateway", "sectionName": "websecure", "namespace": edge_namespace}],
            "rules": [{"backendRefs": [{"name": NAME, "port": 8080}]}],
        }}
    else:
        route = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "spec": {
            "ingressClassName": namespace, "tls": [{"hosts": [HOST], "secretName": "r3b-tls"}],
            "rules": [{"host": HOST, "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {
                "service": {"name": NAME, "port": {"number": 8080}},
            }}]}}],
        }}
    route["metadata"] = {"name": NAME}
    objects.append(route)
    started = time.monotonic()
    import tempfile
    with tempfile.TemporaryDirectory(prefix="cn-r6c-k3s-") as scratch:
        manifest = Path(scratch, "fixture.json")
        manifest.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))
        output([*kube, "create", "-f", manifest], timeout=10)
        try:
            output([*kube, "rollout", "status", "deployment/" + NAME, "--timeout=25s"], timeout=30)
            data = json.loads(output([*kube, "get", "deployment", NAME, "-o", "json"]).stdout)
            context = ssl.create_default_context(cafile=cafile)
            while time.monotonic() - started < 35:
                connection = EdgeHTTPS("127.0.0.1", int(port), timeout=1, context=context, server_name=HOST)
                try:
                    connection.request("GET", "/", headers={"Host": HOST})
                    response = connection.getresponse()
                    response.read()
                    if response.status == 200:
                        elapsed = time.monotonic() - started
                        live = observe({"runtime": "kubernetes", "kubeconfig": kubeconfig, "namespace": namespace,
                                        "service": NAME, "deployment": NAME, "deployment_uid": data["metadata"]["uid"],
                                        "digest": digest})
                        instance = response.getheader("X-Codename-Fixture-Instance")
                        check(response.getheader("X-Codename-Fixture-Build") == BUILD_ID
                              and response.getheader("X-Codename-Fixture-Marker") == "k3s" and instance in live,
                              "HTTPS 리비전 증거와 EndpointSlice 불일치")
                        print(json.dumps({"profile": profile, "seconds": elapsed, "status": 200,
                                          "digest": digest, "build": BUILD_ID, "marker": "k3s", "instance": instance}))
                        return
                except OSError:
                    pass
                finally:
                    connection.close()
                time.sleep(0.2)
            raise RuntimeError("k3s 픽스처 외부 HTTPS 응답 시간 초과")
        finally:
            output([*kube, "delete", "-f", manifest, "--ignore-not-found", "--wait=false"], timeout=15)


if __name__ == "__main__":
    main(*sys.argv[1:])
