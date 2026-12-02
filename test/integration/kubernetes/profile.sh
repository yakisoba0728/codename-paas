#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")/../../.."
fixtures=deploy/helm/kubernetes
profile=${1:?gateway or ingress}
: "${KUBECONFIG:?explicit test kubeconfig required}"
ns="cn-r3b-$(openssl rand -hex 6)"
tmp=$(mktemp -d)
uid=
cert=
edge=
connector=
forward=
k() { kubectl -n "$ns" "$@"; }
inventory() {
  kubectl get ns "$ns" --ignore-not-found -o name
  kubectl get crd -o name | awk '/(gateway.networking.k8s.io|cert-manager.io)$/'
  kubectl get ingressclass "$ns" --ignore-not-found -o name
  if [[ -n "$(kubectl get crd gatewayclasses.gateway.networking.k8s.io --ignore-not-found -o name)" ]]; then
    kubectl get gatewayclass "$ns" --ignore-not-found -o name
  fi
  helm list -A -o json | jq -Sc --arg namespace "$ns" 'map(select(.namespace == $namespace)) | sort_by(.name)'
}
cleanup() {
  local rc=$? failed=0
  trap - EXIT
  set +e
  if [[ -n "$forward" ]]; then kill "$forward" 2>/dev/null; wait "$forward" 2>/dev/null; fi
  if [[ -n "$uid" && "$uid" == "$(kubectl get ns "$ns" -o jsonpath='{.metadata.uid}')" &&
      "$ns" == "$(kubectl get ns "$ns" -o jsonpath='{.metadata.labels.codename\.example/test-run}')" ]]; then
    if (( rc != 0 )); then k get pods,events; fi
    for release in "$connector" "$edge" "$cert"; do
      if [[ -n "$release" ]]; then
        helm uninstall "$release" -n "$ns" --ignore-not-found --wait --timeout 120s || failed=1
      fi
    done
    jq -n --arg uid "$uid" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}' > "$tmp/delete.json"
    kubectl delete --raw "/api/v1/namespaces/$ns" -f "$tmp/delete.json" >/dev/null || failed=1
    kubectl wait --for=delete "namespace/$ns" --timeout=120s || failed=1
  elif [[ -n "$uid" ]]; then
    printf '시험 네임스페이스의 소유권 변경: %s\n' "$ns" >&2
    failed=1
  fi
  if [[ -s "$tmp/before" ]]; then
    inventory > "$tmp/after" || failed=1
    diff -u "$tmp/before" "$tmp/after" || failed=1
  fi
  rm -rf -- "$tmp"
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$failed"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

inventory > "$tmp/before"
kubectl version -o json | jq -er '.serverVersion.gitVersion | select(. == "v1.37.2+k3s1")'
case "$profile" in
  gateway)
    bundle=$(kubectl get crd httproutes.gateway.networking.k8s.io -o jsonpath='{.metadata.annotations.gateway\.networking\.k8s\.io/bundle-version}')
    [[ "$bundle" == "${R3B_GATEWAY_VERSION:?expected Gateway API bundle version}" ]]
    ;;
  ingress)
    if kubectl get crd -o name | rg -F 'gateway.networking.k8s.io'; then exit 1; fi
    ;;
  *) exit 2 ;;
esac
if kubectl get crd -o name | rg '\.cert-manager\.io$'; then
  printf '시험 cert-manager 설치와 충돌하는 CRD가 있습니다.\n' >&2
  exit 1
fi

helm pull oci://ghcr.io/traefik/helm/traefik --version 43.0.0 -d "$tmp"
helm pull oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 -d "$tmp"
(
  cd "$tmp"
  sha256sum --check <<'PINS'
fe6468c289d9128b5d68c587d337630f04c28a8c0e4ad466add1134f91d21ba5  traefik-43.0.0.tgz
9ec67938b2981d8b333af61b3fcf53e26b4f6f5deb7ccda3de4ea116bb373a17  cert-manager-v1.21.3.tgz
PINS
)
kubectl create -f - -o jsonpath='{.metadata.uid}' > "$tmp/uid" <<MANIFEST
apiVersion: v1
kind: Namespace
metadata:
  name: $ns
  labels:
    codename.example/test-run: $ns
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.37
MANIFEST
uid=$(cat "$tmp/uid")
printf '프로필=%s 네임스페이스=%s Gateway_API=%s\n' "$profile" "$ns" "${bundle:-없음}"

k create -f "$fixtures/netcheck.yaml"
k wait --for=condition=Ready pod/r3b-netclient pod/r3b-netcheck --timeout=90s
k exec r3b-netcheck -- touch /tmp/ready
backend_ip=$(k get pod r3b-netcheck -o jsonpath='{.status.podIP}')
k exec r3b-netclient -- wget -q -T 2 -O /dev/null "http://$backend_ip:8080/ready"
k create -f "$fixtures/policy.yaml"
for ((attempt=0; attempt<20; attempt++)); do
  if ! result=$(k exec r3b-netclient -- wget -T 2 -O /dev/null "http://$backend_ip:8080/ready" 2>&1) &&
    [[ "$result" == *"timed out"* || "$result" == *"Connection refused"* ]]; then break; fi
  sleep .2
done
if (( attempt == 20 )); then
  printf 'CNI 차단 확인 실패: %s\n' "$result" >&2
  exit 1
fi
k delete -f "$fixtures/policy.yaml"
for ((attempt=0; attempt<20; attempt++)); do
  if k exec r3b-netclient -- wget -q -T 2 -O /dev/null "http://$backend_ip:8080/ready"; then break; fi
  sleep .2
done
(( attempt < 20 ))
printf 'CNI NetworkPolicy 적용 전후 차단 및 연결 복구 확인\n'

cert="$ns-cert"
helm install "$cert" "$tmp/cert-manager-v1.21.3.tgz" -n "$ns" \
  --set crds.enabled=true --set crds.keep=false --set-string "global.leaderElection.namespace=$ns" \
  --set-string image.digest=sha256:9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc \
  --set-string webhook.image.digest=sha256:055ac8e9de6a0ba6763794838fe38944acc650f68ebe1b01dd8be079e580f458 \
  --set-string cainjector.image.digest=sha256:083d0e906f8eb44e255fe4ff817ae54e49f9ed82e22f1011bb4e9e4f4b8a641f \
  --set-string startupapicheck.image.digest=sha256:1c519d4afca1413d1e4ccd78bdc756184418ab55a34569a3b3de39d32f9974e1 \
  --wait --wait-for-jobs --timeout 180s
openssl req -x509 -newkey rsa:2048 -noenc -sha256 -days 1 -subj /CN=R3B-Fixture-CA \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
k create secret tls r3b-ca --cert="$tmp/ca.pem" --key="$tmp/ca.key"
k create -f "$fixtures/tls.yaml"
k wait certificate/r3b-tls --for=condition=Ready --timeout=90s

edge="$ns-edge"
flags=(--set-string image.digest=sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17)
if [[ "$profile" == gateway ]]; then
  flags+=(--set-string "gatewayClass.name=$ns" --set "providers.kubernetesGateway.namespaces={$ns}")
else
  flags+=(--set-string "ingressClass.name=$ns" --set-string "providers.kubernetesIngress.ingressClass=$ns"
    --set "providers.kubernetesIngress.namespaces={$ns}")
fi
helm install "$edge" "$tmp/traefik-43.0.0.tgz" -n "$ns" --skip-crds \
  -f "$fixtures/$profile-values.yaml" "${flags[@]}" --wait --timeout 120s
if [[ "$profile" == gateway ]]; then
  k wait "gatewayclass/$ns" --for=condition=Accepted --timeout=60s
  k wait gateway/r3b-gateway --for=condition=Programmed --timeout=60s
fi
connector="$ns-runtime"
helm install "$connector" "$fixtures/connector" -n "$ns" --set-string "profile=$profile,className=$ns,gatewayName=r3b-gateway"
k port-forward --address 127.0.0.1 svc/r3b-edge :443 > "$tmp/forward" 2>&1 &
forward=$!
port=
for ((attempt=0; attempt<100; attempt++)); do
  port=$(awk '/^Forwarding from 127\.0\.0\.1:.* -> 8443$/{split($3,a,":"); print a[2]; exit}' "$tmp/forward")
  [[ -z "$port" ]] || break
  kill -0 "$forward"
  sleep .05
done
[[ -n "$port" ]]
R3B_PROFILE="$profile" R3B_NAMESPACE="$ns" R3B_CONNECTOR="$connector" R3B_PORT="$port" \
  R3B_CA="$(cat "$tmp/ca.pem")" go test -tags=integration -p 4 -race -count=1 -v ./test/integration/kubernetes
