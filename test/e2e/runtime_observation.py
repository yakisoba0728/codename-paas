"""Check fixture instance identity against an independent runtime read."""

import json

from process import check, output


def owner_uid(resource, kind):
    owners = [ref["uid"] for ref in resource["metadata"].get("ownerReferences", [])
              if ref.get("controller") and ref["kind"] == kind]
    return owners[0] if len(owners) == 1 else None


def endpoint_instances(service, slices, pods, replica_sets, deployment, digest):
    service_uid = service["metadata"]["uid"]
    deployment_uid = deployment["metadata"]["uid"]
    replicas = {rs["metadata"]["uid"] for rs in replica_sets if owner_uid(rs, "Deployment") == deployment_uid}
    verified = {}
    for pod in pods:
        if owner_uid(pod, "ReplicaSet") not in replicas:
            continue
        containers = pod.get("status", {}).get("containerStatuses", [])
        if any(container.get("ready") and container.get("imageID", "").split("@")[-1] == digest
               for container in containers):
            verified[pod["metadata"]["uid"]] = pod["metadata"]["name"]

    instances = set()
    for part in slices:
        check(owner_uid(part, "Service") == service_uid
              and part["metadata"].get("labels", {}).get("endpointslice.kubernetes.io/managed-by") == "endpointslice-controller.k8s.io",
              "Service 컨트롤러가 소유하지 않는 EndpointSlice")
        for endpoint in part["endpoints"]:
            if not endpoint.get("conditions", {}).get("ready"):
                continue
            ref = endpoint.get("targetRef", {})
            check(ref.get("kind") == "Pod" and isinstance(ref.get("name"), str)
                  and ref["name"] == verified.get(ref.get("uid")),
                  "EndpointSlice가 배포 digest와 소유권을 확인한 Pod를 가리키지 않음")
            instances.add(ref["name"])
    check(instances and instances == set(verified.values()), "준비 Pod와 EndpointSlice 집합 불일치")
    return instances


def observe(deployment):
    if deployment["runtime"] == "kubernetes":
        namespace = deployment["namespace"]
        check(namespace.startswith("cdn-it-"), "일회용 Kubernetes 네임스페이스가 필요")
        kubectl = ["kubectl", "--kubeconfig", deployment["kubeconfig"], "--namespace", namespace, "--request-timeout=5s"]

        def get(*args):
            return json.loads(output([*kubectl, "get", *args, "-o", "json"]).stdout)

        service = get("service", deployment["service"])
        slices = get("endpointslices", "-l", "kubernetes.io/service-name=" + service["metadata"]["name"])["items"]
        pods = get("pods")["items"]
        replicas = get("replicasets")["items"]
        target = get("deployment", deployment["deployment"])
        check(target["metadata"]["uid"] == deployment["deployment_uid"], "승인 Deployment UID 변경")
        return endpoint_instances(service, slices, pods, replicas, target, deployment["digest"])

    check(deployment["runtime"] == "docker", "지원하지 않는 런타임")
    from performance import docker
    ids = deployment["container_ids"]
    check(ids and all(len(item) == 64 and item.isalnum() for item in ids), "시험 컨테이너 ID 형식 오류")
    live = json.loads(docker("inspect", "--type", "container", *ids))
    check(all(item["Config"]["Labels"].get("codename.example/test-run") == deployment["run_id"]
              and item["State"]["Running"]
              and item["Config"]["Image"].endswith("@" + deployment["digest"])
              for item in live),
          "실행 라벨·실행 상태·이미지 digest 확인 실패")
    return {item["Config"]["Hostname"] for item in live}
