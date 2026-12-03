"""Probe the pinned responder through a disposable k3s Gateway or Ingress."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import time

from performance import PERIOD, STABLE_SAMPLES, request
from process import check, output
from revision_image import BUILD_ID, REPO, image_pins
from runtime_observation import observe

HOST = "route.r3b.test"
NAME = "r6c-perf-fixture"


def wait_https(port, context, epoch, allowed, target, samples, limit):
    due = time.monotonic()
    deadline = due + limit
    streak = []
    while due < deadline:
        time.sleep(max(0, due - time.monotonic()))
        probe = request(port, epoch, due, tls=context, host=HOST)
        samples.append(probe)
        if probe.get("status") == 200:
            check(probe.get("build") == BUILD_ID and probe.get("marker") in allowed,
                  "HTTPS 응답에 승인되지 않은 픽스처가 관측됨")
        if probe.get("status") == 200 and probe.get("marker") == target:
            streak.append(probe)
            if len(streak) == STABLE_SAMPLES:
                return streak[0]["finished_s"]
        else:
            streak.clear()
        due = max(due + PERIOD, time.monotonic())
    raise RuntimeError("k3s 픽스처 연속 정상 응답 시간 초과")


def main(profile, namespace, edge_namespace, port, cafile):
    check(os.environ.get("R3B_DISPOSABLE_PROFILE") == "1", "일회용 k3s 프로필이 필요")
    kubeconfig = os.environ["KUBECONFIG"]
    kube = ["kubectl", "--kubeconfig", kubeconfig, "-n", namespace, "--request-timeout=5s"]
    digest = image_pins()[BUILD_ID]
    def workload(marker):
        labels = {"performance-fixture": NAME, "revision": marker}
        pod = {
            "automountServiceAccountToken": False,
            "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "responder", "image": REPO + "@" + digest, "imagePullPolicy": "Never",
                "env": [{"name": "FIXTURE_MARKER", "value": marker}], "ports": [{"containerPort": 8080}],
                "readinessProbe": {"httpGet": {"port": 8080, "path": "/ready"}, "periodSeconds": 1},
                "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
            }],
        }
        return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": NAME + "-" + marker}, "spec": {
            "selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels}, "spec": pod},
        }}

    objects = [
        workload("blue"), workload("green"),
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": NAME}, "spec": {
            "selector": {"performance-fixture": NAME, "revision": "blue"}, "ports": [{"port": 8080}],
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
    with tempfile.TemporaryDirectory(prefix="cn-r6c-k3s-") as scratch:
        manifest = Path(scratch, "fixture.json")
        manifest.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))
        try:
            output([*kube, "create", "-f", manifest], timeout=15)
            for marker in ("blue", "green"):
                output([*kube, "rollout", "status", f"deployment/{NAME}-{marker}", "--timeout=30s"], timeout=35)

            def observe_revision(marker):
                name = f"{NAME}-{marker}"
                data = json.loads(output([*kube, "get", "deployment", name, "-o", "json"]).stdout)
                return observe({"runtime": "kubernetes", "kubeconfig": kubeconfig, "namespace": namespace,
                                "service": NAME, "deployment": name, "deployment_uid": data["metadata"]["uid"],
                                "digest": digest})

            context = ssl.create_default_context(cafile=cafile)
            initial = []
            first = wait_https(int(port), context, started, {"blue"}, "blue", initial, 20)
            before = observe_revision("blue")

            def switch():
                at = time.monotonic() - started
                output([*kube, "patch", "service", NAME, "--type=merge", "-p",
                        '{"spec":{"selector":{"revision":"green"}}}'], timeout=10)
                return at, time.monotonic() - started

            transition = []
            with ThreadPoolExecutor(max_workers=1) as control:
                pending = control.submit(switch)
                stable = wait_https(int(port), context, started, {"blue", "green"}, "green", transition, 20)
                published, acknowledged = pending.result()
            after = observe_revision("green")
            output([*kube, "scale", "deployment/" + NAME + "-blue", "--replicas=0"], timeout=10)
            output([*kube, "wait", "--for=delete", "--timeout=20s", *(f"pod/{pod}" for pod in sorted(before))], timeout=25)
            drained = time.monotonic() - started
            post = []
            wait_https(int(port), context, started, {"green"}, "green", post, 15)
            for sample in initial + transition + post:
                if sample.get("status") == 200:
                    instances = before if sample["marker"] == "blue" else after
                    check(sample["instance"] in instances, "HTTPS 응답이 EndpointSlice 관측과 불일치")
            failures = [sample for sample in transition + post if sample.get("status") != 200]
            last = max((sample["finished_s"] for sample in transition if sample.get("marker") == "blue"), default=None)
            print(json.dumps({"profile": profile, "scope": "service-selector-transition", "first_https_s": first,
                              "digest": digest, "build": BUILD_ID, "selector_requested_s": published,
                              "selector_acknowledged_s": acknowledged, "last_previous_response_s": last,
                              "first_stable_target_response_s": stable, "old_pod_deleted_s": drained,
                              "convergence_upper_bound_s": max(0, last - published) if last is not None else None,
                              "errors": len(failures), "requests": transition + post,
                              "endpoint_instances": {"blue": sorted(before), "green": sorted(after)}}))
            check(not failures and (last is None or last <= drained), "k3s 전환 요청 오류 또는 종료 뒤 이전 응답")
        finally:
            output([*kube, "delete", "-f", manifest, "--ignore-not-found", "--wait=false"], timeout=15)


if __name__ == "__main__":
    main(*sys.argv[1:])
