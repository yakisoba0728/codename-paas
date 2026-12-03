"""Probe the pinned responder through a disposable k3s Gateway or Ingress."""

import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import time

from performance import PERIOD, STABLE_SAMPLES, request, traffic
from process import MeasurementFailure, assert_measurement, check, output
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
            assert_measurement(probe.get("build") == BUILD_ID and probe.get("marker") in allowed, "QR-04",
                  "HTTPS 응답에 승인되지 않은 픽스처가 관측됨")
        if probe.get("status") == 200 and probe.get("marker") == target:
            streak.append(probe)
            if len(streak) == STABLE_SAMPLES:
                return streak[0]["finished_s"]
        else:
            streak.clear()
        due = max(due + PERIOD, time.monotonic())
    raise MeasurementFailure("QR-04", "k3s 픽스처 연속 정상 응답 시간 초과")


def approved_response(sample, endpoints, drained):
    marker = sample.get("marker")
    return (sample.get("status") == 200 and sample.get("build") == BUILD_ID
            and sample.get("instance") in endpoints.get(marker, ())
            and (marker != "blue" or sample["finished_s"] <= drained))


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

            transition, post, requests = [], [], []
            with traffic(int(port), context, started, requests, host=HOST):
                time.sleep(PERIOD)
                published = time.monotonic() - started
                output([*kube, "patch", "service", NAME, "--type=merge", "-p",
                        '{"spec":{"selector":{"revision":"green"}}}'], timeout=10)
                acknowledged = time.monotonic() - started
                stable = wait_https(int(port), context, started, {"blue", "green"}, "green", transition, 20)
                after = observe_revision("green")
                output([*kube, "scale", "deployment/" + NAME + "-blue", "--replicas=0"], timeout=10)
                output([*kube, "wait", "--for=delete", "--timeout=20s", *(f"pod/{pod}" for pod in sorted(before))], timeout=25)
                drained = time.monotonic() - started
                wait_https(int(port), context, started, {"green"}, "green", post, 15)
            endpoints = {"blue": before, "green": after}
            mismatches = [sample for sample in initial + transition + post
                          if sample.get("status") == 200 and not approved_response(sample, endpoints, drained)]
            failures = [sample for sample in requests if not approved_response(sample, endpoints, drained)]
            starts = sorted(sample["started_s"] for sample in requests)
            span = starts[-1] - starts[0] if len(starts) >= 2 else 0
            observed_rps = (len(starts) - 1) / span if span > 0 else 0
            last = max((sample["finished_s"] for sample in requests if sample.get("marker") == "blue"), default=None)
            print(json.dumps({"profile": profile, "scope": "service-selector-transition", "first_https_s": first,
                              "digest": digest, "build": BUILD_ID, "selector_requested_s": published,
                              "selector_acknowledged_s": acknowledged, "last_previous_response_s": last,
                              "first_stable_target_response_s": stable, "old_pod_deleted_s": drained,
                              "convergence_upper_bound_s": max(0, last - published) if last is not None else None,
                              "errors": len(failures), "target_rps": 20, "observed_rps": observed_rps, "requests": requests,
                              "endpoint_mismatches": mismatches,
                              "endpoint_instances": {marker: sorted(values) for marker, values in endpoints.items()}}))
            assert_measurement(not mismatches, "QR-04", "HTTPS 응답이 EndpointSlice·드레인 관측과 불일치")
            assert_measurement(not failures and observed_rps >= 19.8 and any(sample["started_s"] >= drained for sample in requests), "QR-04",
                  "k3s 전환 요청 오류, 20 RPS 부하 부족 또는 드레인 뒤 표본 누락")
        except MeasurementFailure as failure:
            print(f"PERF_K3S_ASSERTION {failure}", flush=True)
            raise
        finally:
            output([*kube, "delete", "-f", manifest, "--ignore-not-found", "--wait=false"], timeout=15)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except MeasurementFailure:
        sys.exit(1)
