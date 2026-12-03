"""Provision pinned prerequisites for the host and disposable k3s profiles."""

from hashlib import file_digest
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from host_k3s_lock import prepared_host
from lab_resources import KUBECONFIG, pins, preflight


CERT = "codename-lab-cert-manager"
GATEWAY_OWNER = "codename.example/lab-gateway-api"
GATEWAY_CRDS = tuple(f"{kind}.gateway.networking.k8s.io" for kind in (
    "backendtlspolicies", "gatewayclasses", "gateways", "grpcroutes", "httproutes",
    "listenersets", "referencegrants", "tcproutes", "tlsroutes", "udproutes",
))
CERT_CRDS = (
    "certificaterequests.cert-manager.io", "certificates.cert-manager.io", "challenges.acme.cert-manager.io",
    "clusterissuers.cert-manager.io", "issuers.cert-manager.io", "orders.acme.cert-manager.io",
)
GATEWAY_POLICY = "safe-upgrades.gateway.networking.k8s.io"
CERT_IMAGES = {
    "controller": "image", "webhook": "webhook.image", "cainjector": "cainjector.image",
    "startupapicheck": "startupapicheck.image",
}


def checked(*args, fd=None, timeout=300, **kwargs):
    return subprocess.run(args, check=True, timeout=timeout, pass_fds=() if fd is None else (fd,), **kwargs)


def resource(kind, *args):
    result = checked("kubectl", "--request-timeout=15s", "get", kind, *args, "-o", "json",
                     capture_output=True, text=True, timeout=20)
    return json.loads(result.stdout)["items"]


def verify(path, digest):
    with path.open("rb") as stream:
        if "sha256:" + file_digest(stream, "sha256").hexdigest() != digest:
            raise RuntimeError(f"tools/versions.lock의 SHA-256과 일치하지 않습니다. {path.name}")


def cert_install(lock, release, namespace, *, shared=False, fd=None):
    version, _, digest = lock["artifact", "cert-manager-helm"]
    if shared:
        # Check ownership before Helm can partially create a competing release.
        for crd in resource("crd"):
            if crd["spec"]["group"] not in ("cert-manager.io", "acme.cert-manager.io"):
                continue
            annotations = crd["metadata"].get("annotations", {})
            if (annotations.get("meta.helm.sh/release-name"), annotations.get("meta.helm.sh/release-namespace")) != (release, namespace):
                raise RuntimeError(f"다른 cert-manager 설치가 CRD를 소유합니다. {crd['metadata']['name']}")
    with tempfile.TemporaryDirectory() as scratch:
        checked("helm", "pull", "oci://quay.io/jetstack/charts/cert-manager", "--version", version, "-d", scratch)
        archive = Path(scratch) / f"cert-manager-{version}.tgz"
        verify(archive, digest)
        flags = ["upgrade", "--install"] if shared else ["install"]
        args = ["--create-namespace", "--set-string", f"fullnameOverride={release}"] if shared else []
        for component, key in CERT_IMAGES.items():
            args += ["--set-string", f'{key}.digest={lock["image", "cert-manager-" + component][1]}']
        checked("helm", *flags, release, archive, "-n", namespace, "--set", "crds.enabled=true",
                "--set", f"crds.keep={str(shared).lower()}", "--set-string", f"global.leaderElection.namespace={namespace}",
                *args, "--wait", "--wait-for-jobs", "--timeout", "180s", fd=fd)


def gateway_install(lock, fd):
    version, _, digest = lock["artifact", "gateway-api-host"]
    with tempfile.TemporaryDirectory() as scratch:
        manifest = Path(scratch) / "gateway.yaml"
        checked("curl", "-fsSL", "--max-time", "45", "-o", manifest,
                f"https://github.com/kubernetes-sigs/gateway-api/releases/download/{version}/standard-install.yaml")
        verify(manifest, digest)
        # Apply the ownership label together with each CRD, policy and binding.
        rendered = checked("kubectl", "label", "--local", "-f", manifest, f"{GATEWAY_OWNER}=true", "-o", "yaml",
                           capture_output=True).stdout
        checked("kubectl", "apply", "--server-side", "--field-manager=codename-lab", "-f", "-",
                input=rendered, fd=fd)
        checked("kubectl", "wait", "--for=condition=Established", "--timeout=90s",
                *(f"crd/{name}" for name in GATEWAY_CRDS))


def established(crd):
    return any(condition["type"] == "Established" and condition["status"] == "True"
               for condition in crd.get("status", {}).get("conditions", ()))


def gateway_ready(crds, version):
    return all(name in crds and established(crds[name]) and
               crds[name]["metadata"].get("annotations", {}).get("gateway.networking.k8s.io/bundle-version") == version
               for name in GATEWAY_CRDS)


def cert_ready(lock, crds):
    if any(name not in crds or not established(crds[name]) for name in CERT_CRDS):
        return False
    version, _, _ = lock["artifact", "cert-manager-helm"]
    deployments = resource("deployment", "-n", CERT, "-l", f"app.kubernetes.io/instance={CERT}")
    pins_by_component = {key: lock["image", f"cert-manager-{key}"][1] for key in CERT_IMAGES if key != "startupapicheck"}
    ready_components = set()
    for deployment in deployments:
        metadata, spec, status = (deployment[key] for key in ("metadata", "spec", "status"))
        component = metadata["labels"]["app.kubernetes.io/component"]
        replicas = spec.get("replicas", 1)
        if (component in pins_by_component and metadata["labels"].get("helm.sh/chart") == f"cert-manager-{version}"
                and status.get("observedGeneration") == metadata["generation"]
                and status.get("availableReplicas", 0) >= replicas > 0
                and status.get("updatedReplicas", 0) == replicas
                and any(container["image"].endswith("@" + pins_by_component[component])
                        for container in spec["template"]["spec"]["containers"])):
            ready_components.add(component)
    if ready_components != pins_by_component.keys():
        return False
    releases = checked("helm", "list", "-n", CERT, "--filter", f"^{CERT}$", "-o", "json",
                       capture_output=True, timeout=20)
    return any(release["status"] == "deployed" and release["chart"] == f"cert-manager-{version}"
               for release in json.loads(releases.stdout))


def host_run(lock, run_id, argv):
    os.environ["KUBECONFIG"] = KUBECONFIG
    os.environ.pop("R3B_DISPOSABLE_PROFILE", None)
    os.environ.pop("R3B_ENCRYPTION_VERIFIED", None)
    version, _, _ = lock["artifact", "gateway-api-host"]
    needs_cert = os.environ.get("CODENAME_TEST_MIXED") != "1"

    def current_crds():
        return {crd["metadata"]["name"]: crd for crd in resource("crd")}

    def current_policies():
        return resource("validatingadmissionpolicies,validatingadmissionpolicybindings",
                        "--field-selector", f"metadata.name={GATEWAY_POLICY}")

    def has_gateway_bundle(crds, policies):
        return (gateway_ready(crds, version) and len(policies) == 2
                and all(policy["metadata"].get("annotations", {}).get("gateway.networking.k8s.io/bundle-version") == version
                        for policy in policies))

    def ready():
        crds = current_crds()
        return has_gateway_bundle(crds, current_policies()) and (not needs_cert or cert_ready(lock, crds))

    def install(fd):
        preflight("k3s", lock)
        crds, policies = current_crds(), current_policies()
        if not has_gateway_bundle(crds, policies):
            charts = resource("helmchart", "-n", "kube-system", "--field-selector", "metadata.name=gateway-api-crd")
            bundle = [crd for name, crd in crds.items() if name in GATEWAY_CRDS] + policies
            if charts or any(item["metadata"].get("labels", {}).get(GATEWAY_OWNER) != "true" for item in bundle):
                raise RuntimeError(f"운영자가 관리하는 Gateway API CRD에 고정된 {version} 번들이 필요합니다.")
            gateway_install(lock, fd)
        if needs_cert and not cert_ready(lock, crds):
            print(f"호스트 cert-manager 공유 사전 요건 설치 또는 갱신 (RUN_ID={run_id})", flush=True)
            cert_install(lock, CERT, CERT, shared=True, fd=fd)

    with prepared_host(run_id, ready, install) as fd:
        print(f"호스트 k3s 공유 잠금 획득 (RUN_ID={run_id})", flush=True)
        env = dict(os.environ, R3B_GATEWAY_VERSION=version, R3B_HOST_PROFILE="1",
                   R3B_SHARED_CERT_MANAGER=CERT if needs_cert else "")
        # Let the profile run its cleanup on interruption while the lock is still held.
        with subprocess.Popen(argv, env=env, pass_fds=(fd,)) as profile:
            try:
                return profile.wait()
            finally:
                if profile.poll() is None:
                    profile.terminate()
                    profile.wait()


def main():
    mode, *args = sys.argv[1:]
    lock = pins()
    if mode == "host":
        return host_run(lock, args[0], args[1:])
    kubeconfig = os.environ["KUBECONFIG"]
    if Path(kubeconfig).resolve() == Path(KUBECONFIG).resolve():
        raise RuntimeError("일회용 k3s 설치에는 전용 KUBECONFIG가 필요합니다.")
    if mode == "cert":
        cert_install(lock, *args)
    else:
        raise ValueError(f"지원하지 않는 k3s 모드 {mode}")
    return 0


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as err:
        sys.exit(str(err))
