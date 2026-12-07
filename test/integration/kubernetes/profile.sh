#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")/../../.."
fixtures=deploy/helm/kubernetes
profile=${1:?gateway or ingress}
if [[ ${CN_PERF_K3S:-} == 1 && ${R3B_DISPOSABLE_PROFILE:-} != 1 ]]; then
  printf '성능 픽스처는 일회용 k3s 프로필에서만 실행합니다.\n' >&2
  exit 2
fi
: "${KUBECONFIG:?explicit test kubeconfig required}"
ci_host_https_port=
if [[ "$profile" == gateway && ${CODENAME_TEST_MIXED:-} == 1 && ${R3B_HOST_PROFILE:-} == 1 &&
      ${RUNNER_ENVIRONMENT:-} == github-hosted && ${GITHUB_ACTIONS:-} == true &&
      -v R3B_CI_HOST_HTTPS_ADDRESS && "$KUBECONFIG" -ef "${CODENAME_HOST_KUBECONFIG:-}" ]]; then
  if [[ ! $R3B_CI_HOST_HTTPS_ADDRESS =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ ]] ||
      (( BASH_REMATCH[1] > 65535 )); then
    printf 'CI k3s의 HTTPS 게시 주소가 올바른 IPv4 루프백 주소가 아닙니다.\n' >&2
    exit 1
  fi
  ci_host_https_port=${BASH_REMATCH[1]}
fi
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
  kubectl get clusterroles,clusterrolebindings,validatingadmissionpolicies,validatingadmissionpolicybindings,ingressclass -o name |
    awk -F/ -v ns="$ns" '$2 == ns || index($2, ns "-") == 1 || $2 == "r3b-edge-" ns "-edge"' | sort
  if [[ -n "$(kubectl get crd gatewayclasses.gateway.networking.k8s.io --ignore-not-found -o name)" ]]; then
    kubectl get gatewayclass "$ns" --ignore-not-found -o name
  fi
  if [[ -z "${R3B_SHARED_CERT_MANAGER:-}" ]]; then
    kubectl get crd,mutatingwebhookconfigurations,validatingwebhookconfigurations -o json |
      jq -r --arg release "$ns-cert" --arg namespace "$edge_ns" '
        .items[]
        | select(.metadata.annotations["meta.helm.sh/release-name"] == $release and
                 .metadata.annotations["meta.helm.sh/release-namespace"] == $namespace)
        | .kind + "/" + .metadata.name' | sort
  fi
  # Namespace deletion also removes Helm's namespaced release records.
  for namespace in "$ns" "$edge_ns"; do
    helm list -n "$namespace" -o json | jq -Sc 'sort_by(.name)'
  done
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
  local rc=$? failed=0 log
  trap - EXIT
  trap '' INT TERM
  set +e
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null
    wait "$forward" || failed=1
  fi
  if (( rc != 0 || failed != 0 )); then
    for log in "$tmp"/forward.*; do
      if [[ -f "$log" ]]; then sed '/^Handling connection for /d' "$log" >&2; fi
    done
  fi
  if [[ ${R3B_DISPOSABLE_PROFILE:-} == 1 ]]; then
    # The job owns the entire cluster. Its launcher removes the container and volumes.
    if (( rc != 0 )); then
      k --request-timeout=5s get pods,events
      if [[ "$edge_ns" != "$ns" ]]; then operator --request-timeout=5s get pods,events; fi
    fi
    rm -rf -- "$tmp"
    if (( rc != 0 )); then exit "$rc"; fi
    exit "$failed"
  fi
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
  if [[ -f "$tmp/before-complete" ]]; then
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

if [[ ${R3B_DISPOSABLE_PROFILE:-} != 1 ]]; then
  inventory > "$tmp/before"
  touch "$tmp/before-complete"
fi
k3s_version=$(awk -F '|' '$1 == "reference" && $2 == "k3s" { print $3 }' tools/versions.lock)
kubectl version -o json | jq -er --arg expected "$k3s_version" '.serverVersion.gitVersion | select(. == $expected)'
case "$profile" in
  gateway)
    bundle=$(kubectl get crd httproutes.gateway.networking.k8s.io -o jsonpath='{.metadata.annotations.gateway\.networking\.k8s\.io/bundle-version}')
    [[ "$bundle" == "${R3B_GATEWAY_VERSION:?expected Gateway API bundle version}" ]]
    ;;
  ingress)
    if kubectl get crd -o name | grep -F 'gateway.networking.k8s.io'; then exit 1; fi
    ;;
  *) exit 2 ;;
esac
if [[ "$KUBECONFIG" -ef "${CODENAME_HOST_KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}" && -z "${R3B_HOST_PROFILE:-}" ]]; then
  printf '호스트 프로필은 run.sh host로 실행해야 합니다.\n' >&2
  exit 1
fi

helm pull oci://ghcr.io/traefik/helm/traefik --version 43.0.0 -d "$tmp"
(
  cd "$tmp"
  sha256sum --check <<'PIN'
fe6468c289d9128b5d68c587d337630f04c28a8c0e4ad466add1134f91d21ba5  traefik-43.0.0.tgz
PIN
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

# The ServiceAccount controller runs asynchronously after Namespace creation.
k wait --for=create serviceaccount/default --timeout=30s
k create -f "$fixtures/netcheck.yaml"
k wait --for=condition=Ready pod/r3b-netclient pod/r3b-netcheck --timeout=90s
if [[ ${R3B_DISPOSABLE_PROFILE:-} == 1 ]]; then
  k exec r3b-netclient -- nslookup kubernetes.default.svc.cluster.local
fi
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
if [[ ${CODENAME_TEST_MIXED:-} == 1 || ${CN_PERF_K3S:-} == 1 ]]; then
  openssl req -new -newkey rsa:2048 -noenc -subj /CN=route.r3b.test \
    -keyout "$tmp/route.key" -out "$tmp/route.csr" 2>/dev/null
  printf 'subjectAltName=DNS:route.r3b.test\nextendedKeyUsage=serverAuth\n' > "$tmp/route.ext"
  openssl x509 -req -sha256 -days 1 -in "$tmp/route.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
    -CAcreateserial -extfile "$tmp/route.ext" -out "$tmp/route.pem" 2>/dev/null
  operator create secret tls r3b-tls --cert="$tmp/route.pem" --key="$tmp/route.key"
else
  if [[ -z "${R3B_SHARED_CERT_MANAGER:-}" ]]; then
    cert="$ns-cert"
    python3 -I scripts/ci/k3s-prerequisites.py cert "$cert" "$edge_ns"
  fi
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
published=
port=
http_port=
alternate_port=
forward_state=
if [[ -n "$ci_host_https_port" ]]; then
  published='{"443":30443}'
  port=$ci_host_https_port
elif [[ ${R3B_DISPOSABLE_PROFILE:-} == 1 && -n ${R3B_NODEPORT_HTTPS:-} ]]; then
  published='{"443":30443}'
  if [[ "$profile" == gateway ]]; then published='{"80":30080,"443":30443,"444":30444}'; fi
  port=$R3B_NODEPORT_HTTPS
  http_port=${R3B_NODEPORT_HTTP:-}
  alternate_port=${R3B_NODEPORT_ALTERNATE:-}
fi
if [[ -n "$published" ]]; then
  # Keep the edge Service intact. The fixture namespace owns the extra Service.
  operator get "svc/$edge_service" -o json |
    jq --argjson published "$published" '
      {apiVersion:"v1",kind:"Service",metadata:{name:"r3b-loopback"},
       spec:{type:"NodePort",selector:.spec.selector,
             ports:[.spec.ports[] | select($published[.port|tostring]) | .nodePort=$published[.port|tostring]]}}' |
    operator create -f -
else
  supervise_forward() {
    local child='' generation ready attempt status https http alternate
    local -a ports=(:443)
    if [[ "$profile" == gateway ]]; then ports+=(:80 :444); fi
    trap 'exit 0' TERM
    trap 'if [[ -n "${child:-}" ]]; then kill "$child" 2>/dev/null || true; wait "$child" || true; fi' EXIT
    for ((generation=0; generation<=2; generation++)); do
      : > "$tmp/forward.$generation"
      kubectl -n "$edge_ns" port-forward --address 127.0.0.1 "svc/$edge_service" "${ports[@]}" \
        > "$tmp/forward.$generation" 2>&1 &
      child=$!
      for ((attempt=0; attempt<100; attempt++)); do
        ready=$(awk -v profile="$profile" '
          $1 == "Forwarding" {split($3, address, ":"); port[$NF] = address[2]}
          END {
            if (port[8443] && (profile != "gateway" || (port[8000] && port[8444])))
              print port[8443], port[8000], port[8444]
          }' "$tmp/forward.$generation")
        if [[ -n "$ready" ]] || ! kill -0 "$child" 2>/dev/null; then break; fi
        sleep .1
      done
      if [[ -z "$ready" ]]; then
        kill "$child" 2>/dev/null || true
        wait "$child" || true
        child=
        printf '시험 포트 포워드 준비 실패: 세대 %d\n' "$generation" >&2
        return 1
      fi

      # Rebind the same loopback addresses so existing probe URLs keep working.
      read -r https http alternate <<< "$ready"
      ports=("$https:443")
      if [[ "$profile" == gateway ]]; then ports+=("$http:80" "$alternate:444"); fi
      # Probes see the last ready generation until every port has been rebound.
      printf '%d %s\n' "$generation" "$ready" > "$forward_state.next"
      mv -- "$forward_state.next" "$forward_state"
      if (( generation > 0 )); then
        printf '시험 포트 포워드 재기동: 세대 %d, 로컬 포트 %s\n' "$generation" "$ready" >&2
      fi

      status=0
      wait "$child" || status=$?
      child=
      printf '시험 포트 포워드 종료: 세대 %d, 종료 코드 %d\n' "$generation" "$status" >&2
    done
    printf '시험 포트 포워드 재기동 한도 초과\n' >&2
    return 1
  }
  forward_state="$tmp/forward-ready"
  supervise_forward &
  forward=$!
  for ((attempt=0; attempt<100; attempt++)); do
    if [[ -s "$forward_state" ]]; then
      read -r _ port http_port alternate_port < "$forward_state"
      break
    fi
    kill -0 "$forward" 2>/dev/null
    sleep .1
  done
  (( attempt < 100 )) || exit 1
fi
if [[ ${CN_PERF_K3S:-} == 1 ]]; then
  python3 -E -B test/e2e/k3s_revision.py "$profile" "$ns" "$edge_ns" "$port" "$tmp/ca.pem"
  exit
fi
coverage_flags=()
if [[ -n ${R3B_COVERPROFILE:-} ]]; then
  coverage_flags=(-coverpkg=./internal/adapters/kubernetes -coverprofile="$R3B_COVERPROFILE")
fi
test_flags=(-race)
if [[ -n ${R3B_TEST_RUN:-} ]]; then
  test_flags=(-run "$R3B_TEST_RUN")
fi
target=./test/integration/kubernetes
tags=integration
if [[ -n ${R3B_INVENTORY_NODE:-} ]]; then tags+=,k3s_inventory; fi
if [[ ${CODENAME_TEST_MIXED:-} == 1 ]]; then target=./test/integration/mixed; fi
# The product rollout drives the control-plane roles of the Docker product fixture against this namespace.
if [[ ${CODENAME_TEST_K3S_PRODUCT:-} == 1 ]]; then target=./test/integration/docker; fi
run_profile_tests() {
  if [[ -z ${R3B_PREBUILT_TEST_DIR:-} ]]; then
    go test -tags="$tags" -p 4 -count=1 -v "${test_flags[@]}" "${coverage_flags[@]}" "$target"
    return
  fi
  local -a args=(-test.v=test2json -test.count=1)
  if [[ -n ${R3B_COVERPROFILE:-} ]]; then args+=("-test.coverprofile=$R3B_COVERPROFILE"); fi
  if [[ -n ${R3B_TEST_RUN:-} ]]; then args+=("-test.run=$R3B_TEST_RUN"); fi
  (
    cd "$target"
    go tool test2json -t -p "github.com/codename-dev/codename/${target#./}" \
      "$R3B_PREBUILT_TEST_DIR/${target##*/}.test" "${args[@]}"
  )
}
R3B_CNI_VERIFIED=1 R3B_PROFILE="$profile" R3B_NAMESPACE="$ns" R3B_GATEWAY_NAMESPACE="$edge_ns" R3B_CONNECTOR="$connector" R3B_PORT="$port" \
  R3B_HTTP_PORT="$http_port" R3B_ALTERNATE_PORT="$alternate_port" R3B_PORT_FORWARD_STATE="$forward_state" \
  R3B_CA="$(cat "$tmp/ca.pem")" run_profile_tests
