#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
cd -- "$script_dir"
export CODENAME_INTEGRATION_RUN_ID=${CODENAME_INTEGRATION_RUN_ID:-$(openssl rand -hex 6)}
[[ "$CODENAME_INTEGRATION_RUN_ID" =~ ^[a-z0-9]{6,16}$ ]]
case "${1:-}" in
  host)
    if [[ ${CI_PROFILE:-pr} != protected ]]; then
      printf '호스트 k3s는 CI_PROFILE=protected에서 실행하세요.\n' >&2
      exit 2
    fi
    cd ../../..
    exec python3 -I scripts/ci/k3s-prerequisites.py host "$CODENAME_INTEGRATION_RUN_ID" \
      ./test/integration/kubernetes/profile.sh gateway
    ;;
  isolated)
    case "${2:-}" in
      gateway|ingress|inventory)
        exec timeout --signal=TERM --kill-after=20s 280s "$script_dir/run.sh" isolated-job "$2"
        ;;
      "")
        "$script_dir/run.sh" isolated ingress
        exec "$script_dir/run.sh" isolated gateway
        ;;
      *) printf '지원하지 않는 일회용 k3s 프로필: %s\n' "$2" >&2; exit 2 ;;
    esac
    ;;
  isolated-job) profile=${2:?} ;;
  *) printf '사용법: %s host|isolated [gateway|ingress|inventory]\n' "$0" >&2; exit 2 ;;
esac
[[ "$profile" == ingress || "$profile" == gateway || "$profile" == inventory ]]
[[ -z "${DOCKER_HOST:-}" && "$(docker context show)" == default ]]
snapshotter=${CODENAME_K3S_SNAPSHOTTER:-${K3S_SNAPSHOTTER:-overlayfs}}
[[ "$snapshotter" == native || "$snapshotter" == overlayfs ]]
name="cdn-it-$CODENAME_INTEGRATION_RUN_ID-$profile-k3s"
label="codename.example/test-run=$name"
started=$SECONDS
hash=$(printf '%s' "$name" | sha256sum)
subnet=$((16#${hash:0:2}))
tmp=$(mktemp -d)
net=
id=
agent=
volumes=
cleanup() {
  local rc=$? failed=0
  trap - EXIT
  trap '' INT TERM
  set +e
  if [[ -n "$agent" ]]; then docker rm -fv "$agent" || failed=1; fi
  if [[ -n "$id" ]]; then
    docker rm -fv "$id" || failed=1
    for volume in $volumes; do
      [[ -z "$(docker volume ls --filter "name=$volume" -q)" ]] || failed=1
    done
  fi
  if [[ -n "$net" ]]; then docker network rm "$net" || failed=1; fi
  [[ -z "$(docker ps -aq --filter "label=$label")" ]] || failed=1
  [[ -z "$(docker network ls -q --filter "label=$label")" ]] || failed=1
  rm -rf -- "$tmp"
  printf '일회용 k3s 프로필=%s 실행=%s 네트워크=%s 정리=%d 소요=%d초\n' \
    "$profile" "$name" "$net" "$failed" "$((SECONDS - started))"
  printf '일회용 k3s 리소스 정리 상태: %s\n' "$failed"
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$failed"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

k3s_image=docker.io/rancher/k3s@sha256:21ea6e0fac4e3930c2ce8aa40ddd41a8b18cb3e9a0222c030dc005e7e88c4332
net=$(docker network create --label "$label" "$name")
storage=()
if [[ -n ${CODENAME_K3S_TMPFS_BYTES:-} ]]; then
  [[ $CODENAME_K3S_TMPFS_BYTES =~ ^[1-9][0-9]*$ ]]
  storage=(--tmpfs "/var/lib/rancher/k3s:size=$CODENAME_K3S_TMPFS_BYTES,mode=0700")
fi
id=$(docker create --privileged --cgroupns private --name "$name" --label "$label" --network "$net" -p 127.0.0.1::6443 "${storage[@]}" \
  "$k3s_image" server \
  --disable=traefik,servicelb,gateway-api-crd,metrics-server,local-storage --disable-helm-controller \
  --node-name="$name" --tls-san="$name" --snapshotter="$snapshotter" --cluster-cidr="10.68.$subnet.0/24" \
  --service-cidr="10.69.$subnet.0/24" --cluster-dns="10.69.$subnet.10" --secrets-encryption)
volumes=$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$id")
docker start "$id" >/dev/null
listen=$(docker port "$id" 6443/tcp)
printf '일회용 k3s 프로필=%s 실행=%s 네트워크=%s API=%s snapshotter=%s\n' \
  "$profile" "$name" "$net" "$listen" "$snapshotter"
export KUBECONFIG="$tmp/kubeconfig" R3B_DISPOSABLE_PROFILE=1
unset R3B_HOST_PROFILE R3B_SHARED_CERT_MANAGER
for ((attempt=0; attempt<120; attempt++)); do
  if docker exec "$id" cat /etc/rancher/k3s/k3s.yaml > "$tmp/server-config" 2>/dev/null; then
    sed "s|https://127.0.0.1:6443|https://$listen|" "$tmp/server-config" > "$KUBECONFIG"
    if [[ -n "$(kubectl --request-timeout=3s get node -o name 2>/dev/null)" ]]; then break; fi
  fi
  sleep 1
done
if (( attempt == 120 )); then
  printf 'k3s API 준비 시간이 초과됐습니다. %s\n' "$listen" >&2
  docker inspect --format '{{json .State}}' "$id" >&2 || true
  docker exec "$id" stat -f -c '%T' /var/lib/rancher/k3s >&2 || true
  docker logs --tail 100 "$id" >&2 || true
  if [[ -s $KUBECONFIG ]]; then
    kubectl --request-timeout=5s get node -o name >&2 || true
  fi
  exit 1
fi
kubectl wait "node/$name" --for=condition=Ready --timeout=90s
if [[ "$profile" == inventory ]]; then
  docker exec "$id" cat /var/lib/rancher/k3s/server/node-token > "$tmp/node-token"
  agent=$(docker create --privileged --cgroupns private --name "$name-agent" --label "$label" --network "$net" \
    --mount "type=bind,src=$tmp/node-token,dst=/run/k3s-token,readonly" -e K3S_TOKEN_FILE=/run/k3s-token \
    "$k3s_image" agent --server="https://$name:6443" --node-name="$name-agent" --snapshotter="$snapshotter")
  volumes+=" $(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$agent")"
  docker start "$agent" >/dev/null
  kubectl wait "node/$name-agent" --for=create --timeout=75s
  kubectl wait "node/$name-agent" --for=condition=Ready --timeout=75s
  kubectl label "node/$name" codename.example/placement-inventory=east
  (
    cd ../../..
    R3B_INVENTORY_NODE="$name" go test -tags=integration -p 4 -count=1 -timeout=30s -v \
      -run '^TestNodeInventoryOnK3s$' ./test/integration/kubernetes
  )
  exit
fi
if [[ -n ${CODENAME_K3S_IMAGE_ARCHIVE_DIR:-} ]]; then
  archives=$(realpath -e "$CODENAME_K3S_IMAGE_ARCHIVE_DIR")
  shopt -s nullglob
  files=("$archives"/*.tar)
  (( ${#files[@]} > 0 ))
  platform=$(kubectl get "node/$name" -o jsonpath='{.status.nodeInfo.operatingSystem}/{.status.nodeInfo.architecture}')
  import_flags=(--local --platform "$platform" --snapshotter "$snapshotter")
  if [[ "$snapshotter" == overlayfs ]]; then import_flags+=(--no-unpack); fi
  for archive in "${files[@]}"; do
    docker exec -i "$id" /bin/ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io \
      images import "${import_flags[@]}" - < "$archive"
  done
fi
kubectl wait -n kube-system deployment/coredns --for=create --timeout=90s
if ! kubectl rollout status -n kube-system deployment/coredns --timeout=90s; then
  kubectl -n kube-system --request-timeout=5s get pods,events
  exit 1
fi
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
if [[ "$profile" == ingress ]]; then
  ./profile.sh ingress
  exit
fi
(
  cd ../../..
  CODENAME_TEST_K3S=1 CODENAME_K3S_FIXTURE_CONFIG="$KUBECONFIG" \
    go test -tags=integration -p 4 -race -count=1 -timeout=90s -v \
      -run '^TestK3s_NamespaceBoundary$' ./internal/testkit
)
IFS='|' read -r _ _ R3B_GATEWAY_VERSION _ gateway_digest < <(
  awk -F '|' '$1 == "artifact" && $2 == "gateway-api" { print }' ../../../tools/versions.lock
)
export R3B_GATEWAY_VERSION
curl -fsSL "https://github.com/kubernetes-sigs/gateway-api/releases/download/$R3B_GATEWAY_VERSION/standard-install.yaml" -o "$tmp/gateway.yaml"
printf '%s  %s\n' "${gateway_digest#sha256:}" "$tmp/gateway.yaml" | sha256sum --check
kubectl create -f "$tmp/gateway.yaml"
resources=$(kubectl get -f "$tmp/gateway.yaml" -o name)
mapfile -t crds < <(rg '^customresourcedefinition\.' <<< "$resources")
kubectl wait --for=condition=Established --timeout=90s "${crds[@]}"
./profile.sh gateway
