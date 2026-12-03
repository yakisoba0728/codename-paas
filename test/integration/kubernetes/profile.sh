#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")/../../.."
fixtures=deploy/helm/kubernetes
profile=${1:?gateway or ingress}
: "${KUBECONFIG:?explicit test kubeconfig required}"
run_id=${CODENAME_INTEGRATION_RUN_ID:-$(openssl rand -hex 6)}
[[ "$run_id" =~ ^[a-z0-9]{6,16}$ ]]
ns="cdn-it-$run_id-$profile"
edge_ns="$ns"
if [[ "$profile" == gateway ]]; then edge_ns="$ns-edge"; fi
tmp=$(mktemp -d)
uid=
edge_uid=
cert=
edge=
connector=
forward=
k() { kubectl -n "$ns" "$@"; }
operator() { kubectl -n "$edge_ns" "$@"; }
inventory() {
  kubectl get ns -l "codename.example/test-run=$ns" -o name
  kubectl get crd -o json | jq -r --arg release "$ns-cert" --arg namespace "$edge_ns" '
    .items[]
    | select(.spec.group == "gateway.networking.k8s.io" or
        (.metadata.annotations["meta.helm.sh/release-name"] == $release and
         .metadata.annotations["meta.helm.sh/release-namespace"] == $namespace))
    | .metadata.name' | sort
  kubectl get ingressclass "$ns" --ignore-not-found -o name
  if [[ -n "$(kubectl get crd gatewayclasses.gateway.networking.k8s.io --ignore-not-found -o name)" ]]; then
    kubectl get gatewayclass "$ns" --ignore-not-found -o name
  fi
  helm list -A -o json | jq -Sc --arg namespace "$ns" 'map(select(.namespace == $namespace or .namespace == ($namespace + "-edge"))) | sort_by(.name)'
}
owned_namespace() {
  [[ -n "$2" && "$2" == "$(kubectl get ns "$1" -o jsonpath='{.metadata.uid}')" &&
      "$ns" == "$(kubectl get ns "$1" -o jsonpath='{.metadata.labels.codename\.example/test-run}')" ]]
}
delete_namespace() {
  jq -n --arg uid "$2" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}' > "$tmp/delete.json"
  kubectl delete --raw "/api/v1/namespaces/$1" -f "$tmp/delete.json" >/dev/null &&
    kubectl wait --for=delete "namespace/$1" --timeout=120s
}
cleanup() {
  local rc=$? failed=0
  trap - EXIT
  set +e
  if [[ -n "$forward" ]]; then kill "$forward" 2>/dev/null; wait "$forward" 2>/dev/null; fi
  if owned_namespace "$ns" "$uid"; then
    if (( rc != 0 )); then k get pods,events; fi
    if [[ -n "$connector" ]]; then
      helm uninstall "$connector" -n "$ns" --ignore-not-found --wait --timeout 120s || failed=1
    fi
  elif [[ -n "$uid" ]]; then
    printf '시험 네임스페이스의 소유권 변경: %s\n' "$ns" >&2
    failed=1
  fi
  local operator_uid=$uid
  if [[ "$edge_ns" != "$ns" ]]; then operator_uid=$edge_uid; fi
  if owned_namespace "$edge_ns" "$operator_uid"; then
    if (( rc != 0 )) && [[ "$edge_ns" != "$ns" ]]; then operator get pods,events; fi
    for release in "$edge" "$cert"; do
      if [[ -n "$release" ]]; then
        helm uninstall "$release" -n "$edge_ns" --ignore-not-found --wait --timeout 120s || failed=1
      fi
    done
  elif [[ -n "$operator_uid" ]]; then
    printf '시험 네임스페이스의 소유권 변경: %s\n' "$edge_ns" >&2
    failed=1
  fi
  if owned_namespace "$ns" "$uid"; then delete_namespace "$ns" "$uid" || failed=1; fi
  if owned_namespace "$edge_ns" "$edge_uid"; then delete_namespace "$edge_ns" "$edge_uid" || failed=1; fi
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
if [[ ${CODENAME_TEST_MIXED:-} != 1 ]] && kubectl get crd -o name | rg '\.cert-manager\.io$'; then
  printf '시험 cert-manager 설치와 충돌하는 CRD가 있습니다.\n' >&2
  exit 1
fi

helm pull oci://ghcr.io/traefik/helm/traefik --version 43.0.0 -d "$tmp"
(
  cd "$tmp"
  sha256sum --check <<'PINS'
fe6468c289d9128b5d68c587d337630f04c28a8c0e4ad466add1134f91d21ba5  traefik-43.0.0.tgz
PINS
  if [[ ${CODENAME_TEST_MIXED:-} != 1 ]]; then
    helm pull oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 -d "$tmp"
    sha256sum --check <<'PINS'
9ec67938b2981d8b333af61b3fcf53e26b4f6f5deb7ccda3de4ea116bb373a17  cert-manager-v1.21.3.tgz
PINS
  fi
)
create_namespace() {
  kubectl create -f - -o jsonpath='{.metadata.uid}' <<MANIFEST
apiVersion: v1
kind: Namespace
metadata:
  name: $1
  labels:
    codename.example/test-run: $ns
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.37
MANIFEST
}
uid=$(create_namespace "$ns")
if [[ "$edge_ns" != "$ns" ]]; then edge_uid=$(create_namespace "$edge_ns"); fi
printf '프로필=%s 네임스페이스=%s 운영자_네임스페이스=%s Gateway_API=%s\n' "$profile" "$ns" "$edge_ns" "${bundle:-없음}"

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

openssl req -x509 -newkey rsa:2048 -noenc -sha256 -days 1 -subj /CN=R3B-Fixture-CA \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
if [[ ${CODENAME_TEST_MIXED:-} == 1 ]]; then
  openssl req -new -newkey rsa:2048 -noenc -subj /CN=route.r3b.test \
    -keyout "$tmp/route.key" -out "$tmp/route.csr" 2>/dev/null
  printf 'subjectAltName=DNS:route.r3b.test\nextendedKeyUsage=serverAuth\n' > "$tmp/route.ext"
  openssl x509 -req -sha256 -days 1 -in "$tmp/route.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
    -CAcreateserial -extfile "$tmp/route.ext" -out "$tmp/route.pem" 2>/dev/null
  operator create secret tls r3b-tls --cert="$tmp/route.pem" --key="$tmp/route.key"
else
  cert="$ns-cert"
  helm install "$cert" "$tmp/cert-manager-v1.21.3.tgz" -n "$edge_ns" \
    --set crds.enabled=true --set crds.keep=false --set-string "global.leaderElection.namespace=$edge_ns" \
    --set-string image.digest=sha256:9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc \
    --set-string webhook.image.digest=sha256:055ac8e9de6a0ba6763794838fe38944acc650f68ebe1b01dd8be079e580f458 \
    --set-string cainjector.image.digest=sha256:083d0e906f8eb44e255fe4ff817ae54e49f9ed82e22f1011bb4e9e4f4b8a641f \
    --set-string startupapicheck.image.digest=sha256:1c519d4afca1413d1e4ccd78bdc756184418ab55a34569a3b3de39d32f9974e1 \
    --wait --wait-for-jobs --timeout 180s
  operator create secret tls r3b-ca --cert="$tmp/ca.pem" --key="$tmp/ca.key"
  operator create -f "$fixtures/tls.yaml"
  operator wait certificate/r3b-tls --for=condition=Ready --timeout=90s
fi

edge="$ns-edge"
edge_service=r3b-edge
flags=(--set-string image.digest=sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17)
if [[ ${CODENAME_TEST_MIXED:-} == 1 ]]; then
  edge_service="$edge"
  flags+=(--set-string "fullnameOverride=$edge_service")
fi
if [[ "$profile" == gateway ]]; then
  flags+=(--set-string "gatewayClass.name=$ns" --set "providers.kubernetesGateway.namespaces={$ns,$edge_ns}")
  for listener in websecure web webalternate; do
    flags+=(--set-string "gateway.listeners.$listener.namespacePolicy.from=Selector"
      --set-json "gateway.listeners.$listener.namespacePolicy.selector={\"matchLabels\":{\"kubernetes.io/metadata.name\":\"$ns\"}}")
  done
else
  flags+=(--set-string "ingressClass.name=$ns" --set-string "providers.kubernetesIngress.ingressClass=$ns"
    --set "providers.kubernetesIngress.namespaces={$ns}")
fi
helm install "$edge" "$tmp/traefik-43.0.0.tgz" -n "$edge_ns" --skip-crds \
  -f "$fixtures/$profile-values.yaml" "${flags[@]}" --wait --timeout 120s
if [[ "$profile" == gateway ]]; then
  k wait "gatewayclass/$ns" --for=condition=Accepted --timeout=60s
  operator wait gateway/r3b-gateway --for=condition=Programmed --timeout=60s
fi
connector="$ns-runtime"
helm install "$connector" "$fixtures/connector" -n "$ns" --set-string "profile=$profile,className=$ns,gatewayName=r3b-gateway,gatewayNamespace=$edge_ns"
ports=(:443)
if [[ "$profile" == gateway ]]; then ports+=(:80 :444); fi
kubectl -n "$edge_ns" port-forward --address 127.0.0.1 "svc/$edge_service" "${ports[@]}" > "$tmp/forward" 2>&1 &
forward=$!
forwarded_port() {
  awk -v target="$1" '$1 == "Forwarding" && $NF == target {split($3,a,":"); print a[2]; exit}' "$tmp/forward"
}
port=
http_port=
alternate_port=
for ((attempt=0; attempt<100; attempt++)); do
  port=$(forwarded_port 8443)
  if [[ "$profile" == gateway ]]; then
    http_port=$(forwarded_port 8000)
    alternate_port=$(forwarded_port 8444)
  fi
  if [[ -n "$port" ]] && { [[ "$profile" != gateway ]] || [[ -n "$http_port" && -n "$alternate_port" ]]; }; then break; fi
  kill -0 "$forward" 2>/dev/null
  sleep .1
done
(( attempt < 100 )) || { cat "$tmp/forward" >&2; exit 1; }
coverage_flags=()
if [[ -n ${R3B_COVERPROFILE:-} ]]; then
  coverage_flags=(-coverpkg=./internal/adapters/kubernetes -coverprofile="$R3B_COVERPROFILE")
fi
test_flags=(-race)
if [[ -n ${R3B_TEST_RUN:-} ]]; then
  test_flags=(-run "$R3B_TEST_RUN")
fi
target=./test/integration/kubernetes
if [[ ${CODENAME_TEST_MIXED:-} == 1 ]]; then target=./test/integration/mixed; fi
R3B_CNI_VERIFIED=1 R3B_PROFILE="$profile" R3B_NAMESPACE="$ns" R3B_GATEWAY_NAMESPACE="$edge_ns" R3B_CONNECTOR="$connector" R3B_PORT="$port" \
  R3B_HTTP_PORT="$http_port" R3B_ALTERNATE_PORT="$alternate_port" R3B_CA="$(cat "$tmp/ca.pem")" go test -tags=integration -p 4 -count=1 -v "${test_flags[@]}" "${coverage_flags[@]}" "$target"
