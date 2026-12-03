#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
export CODENAME_INTEGRATION_RUN_ID=${CODENAME_INTEGRATION_RUN_ID:-$(openssl rand -hex 6)}
[[ "$CODENAME_INTEGRATION_RUN_ID" =~ ^[a-z0-9]{6,16}$ ]]
case "${1:-}" in
  host)
    export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
    export R3B_GATEWAY_VERSION=v1.6.3
    if [[ ${CODENAME_TEST_MIXED:-} == 1 ]]; then exec ./profile.sh gateway; fi
    exec flock --close -x "/tmp/codename-r3b-host-k3s-v2-$UID.lock" ./profile.sh gateway
    ;;
  isolated) ;;
  *) printf '사용법: %s host|isolated\n' "$0" >&2; exit 2 ;;
esac
[[ -z "${DOCKER_HOST:-}" && "$(docker context show)" == default ]]
name="cdn-it-$CODENAME_INTEGRATION_RUN_ID-k3s"
label="codename.example/test-run=$name"
tmp=$(mktemp -d)
net=
id=
agent=
volumes=
cleanup() {
  local rc=$? failed=0
  trap - EXIT
  set +e
  if [[ -n "$agent" ]]; then docker rm -fv "$agent" || failed=1; fi
  if [[ -n "$id" ]]; then docker rm -fv "$id" || failed=1; fi
  for volume in $volumes; do
    [[ -z "$(docker volume ls --filter "name=$volume" -q)" ]] || failed=1
  done
  if [[ -n "$net" ]]; then docker network rm "$net" || failed=1; fi
  [[ -z "$(docker ps -aq --filter "label=$label")" ]] || failed=1
  [[ -z "$(docker network ls -q --filter "label=$label")" ]] || failed=1
  rm -rf -- "$tmp"
  printf '일회용 k3s 리소스 정리 상태: %s\n' "$failed"
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$failed"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

k3s_image=docker.io/rancher/k3s@sha256:21ea6e0fac4e3930c2ce8aa40ddd41a8b18cb3e9a0222c030dc005e7e88c4332
node_flags=()
if [[ ${R3B_NODE_LABEL_LAB:-} == 1 ]]; then
  export R3B_MATCH_NODE="$name-worker" R3B_OTHER_NODE="$name"
  node_flags=(--node-name "$R3B_OTHER_NODE" --node-label codename.example/test-placement=other)
fi
net=$(docker network create --label "$label" "$name")
id=$(docker create --privileged --name "$name" --label "$label" --network "$net" -p 127.0.0.1::6443 \
  "$k3s_image" server "${node_flags[@]}" \
  --disable=traefik,servicelb,gateway-api-crd,metrics-server,local-storage --disable-helm-controller \
  --cluster-cidr=10.68.0.0/16 --service-cidr=10.69.0.0/16 --cluster-dns=10.69.0.10 --secrets-encryption)
volumes=$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$id")
docker start "$id" >/dev/null
listen=$(docker port "$id" 6443/tcp)
export KUBECONFIG="$tmp/kubeconfig"
for ((attempt=0; attempt<120; attempt++)); do
  if docker exec "$id" cat /etc/rancher/k3s/k3s.yaml > "$tmp/server-config" 2>/dev/null; then
    sed "s|https://127.0.0.1:6443|https://$listen|" "$tmp/server-config" > "$KUBECONFIG"
    if [[ -n "$(kubectl --request-timeout=3s get node -o name 2>/dev/null)" ]]; then break; fi
  fi
  sleep 1
done
(( attempt < 120 ))
kubectl wait node --all --for=condition=Ready --timeout=90s
for ((attempt=0; attempt<30; attempt++)); do
  if encryption=$(docker exec "$id" k3s secrets-encrypt status 2>&1) &&
    rg -x 'Encryption Status: Enabled' <<< "$encryption"; then break; fi
  sleep 1
done
if (( attempt == 30 )); then
  printf '%s\n' "$encryption" >&2
  docker logs "$id" 2>&1 | rg 'secret-encrypt error ID' | tail -5 >&2 || true
  exit 1
fi
export R3B_ENCRYPTION_VERIFIED=1
if [[ ${R3B_NODE_LABEL_LAB:-} == 1 ]]; then
  K3S_TOKEN=$(docker exec "$id" cat /var/lib/rancher/k3s/server/node-token)
  export K3S_TOKEN
  agent=$(docker create --privileged --name "$R3B_MATCH_NODE" --label "$label" --network "$net" --env K3S_TOKEN \
    "$k3s_image" agent --server "https://$name:6443" --node-name "$R3B_MATCH_NODE" \
    --node-label codename.example/test-placement=workload)
  unset K3S_TOKEN
  volumes+=" $(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$agent")"
  docker start "$agent" >/dev/null
  for ((attempt=0; attempt<90; attempt++)); do
    if kubectl get node "$R3B_MATCH_NODE" -o name 2>/dev/null; then break; fi
    sleep 1
  done
  (( attempt < 90 ))
  kubectl wait "node/$R3B_MATCH_NODE" --for=condition=Ready --timeout=90s
fi
if [[ ${R3B_ONLY_PROFILE:-} != gateway ]]; then ./profile.sh ingress; fi
if [[ ${R3B_ONLY_PROFILE:-} == ingress ]]; then exit 0; fi

export R3B_GATEWAY_VERSION=v1.7.0
curl -fsSL "https://github.com/kubernetes-sigs/gateway-api/releases/download/$R3B_GATEWAY_VERSION/standard-install.yaml" -o "$tmp/gateway.yaml"
(
  cd "$tmp"
  sha256sum --check <<'PIN'
4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1  gateway.yaml
PIN
)
kubectl create -f "$tmp/gateway.yaml"
resources=$(kubectl get -f "$tmp/gateway.yaml" -o name)
mapfile -t crds < <(rg '^customresourcedefinition\.' <<< "$resources")
kubectl wait --for=condition=Established --timeout=90s "${crds[@]}"
./profile.sh gateway
kubectl delete -f "$tmp/gateway.yaml" --wait --timeout=90s
[[ -z "$(kubectl get -f "$tmp/gateway.yaml" --ignore-not-found -o name)" ]]
