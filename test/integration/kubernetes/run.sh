#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
if [[ -n ${CODENAME_K3S_IMAGE_CACHE_DIR:-} ]]; then
  CODENAME_K3S_IMAGE_CACHE_DIR=$(realpath -m -- "$CODENAME_K3S_IMAGE_CACHE_DIR")
fi
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
cd -- "$script_dir"
repo_root=$(cd ../../.. && pwd)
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
        budget=280s
        # Gateway certificate setup and the rollback cases share the outer fixture budget.
        if [[ "$2" == gateway ]]; then budget=360s; fi
        if [[ -n ${R3B_PREBUILT_TEST_DIR:-} && ${CODENAME_TEST_K3S_PRODUCT:-} != 1 ]]; then
          budget=480s
        fi
        # The RC ledger runs its D·K Gateway product cells in this profile and states their budget.
        if [[ -n ${R3B_PROFILE_BUDGET:-} ]]; then
          [[ $R3B_PROFILE_BUDGET =~ ^[1-9][0-9]{1,3}s$ ]]
          budget=$R3B_PROFILE_BUDGET
        fi
        if [[ "$2" != inventory && -z ${CODENAME_K3S_IMAGE_ARCHIVE_DIR:-} &&
              -n ${CODENAME_K3S_IMAGE_CACHE_DIR:-} ]]; then
          export CODENAME_K3S_IMAGE_ARCHIVE_DIR="$CODENAME_K3S_IMAGE_CACHE_DIR"
          "$repo_root/scripts/ci/prepare-runner" k3s-images "$CODENAME_K3S_IMAGE_ARCHIVE_DIR"
        fi
        exec timeout --signal=TERM --kill-after=20s "$budget" "$script_dir/run.sh" isolated-job "$2"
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
# shellcheck source=scripts/dev/fixture-labels.bash
source "$repo_root/scripts/dev/fixture-labels.bash"
fixture_labels
labels=(--label "$label" "${FIXTURE_LABEL_ARGS[@]}")
archive_path=/codename-fixtures/images
archives=
archive_mount=()
if [[ -n ${CODENAME_K3S_IMAGE_ARCHIVE_DIR:-} && "$profile" != inventory ]]; then
  archives=$(realpath -e -- "$CODENAME_K3S_IMAGE_ARCHIVE_DIR")
  [[ -d "$archives" ]]
  # prepare-runner uses the same lock while replacing archive files.
  exec {archive_lock}<>"$archives/.lock"
  flock --shared "$archive_lock"
  shopt -s nullglob
  files=("$archives"/*.tar)
  shopt -u nullglob
  (( ${#files[@]} > 0 ))
  if [[ ${CN_PERF_K3S:-} != 1 || -e $archives/SHA256SUMS ]]; then
    if ! (cd -- "$archives" && LC_ALL=C sha256sum -- *.tar | cmp -s -- SHA256SUMS -); then
      printf 'k3s OCI 아카이브의 SHA256SUMS가 일치하지 않습니다. %s\n' "$archives" >&2
      exit 1
    fi
  fi
  if [[ ${CN_PERF_K3S:-} != 1 ]]; then
    "$repo_root/scripts/ci/prepare-runner" verify-k3s-images "$archives"
  fi
  archive_mount=(--mount "type=bind,src=$archives,dst=$archive_path,readonly")
fi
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
  if [[ -z "$id" ]]; then
    id=$(docker ps -aq --filter "label=$label" --filter "name=^/$name$") || failed=1
  fi
  if [[ -z "$net" ]]; then
    net=$(docker network ls -q --filter "label=$label" --filter "name=^$name$") || failed=1
  fi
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
node_flags=()
if [[ ${R3B_NODE_LABEL_LAB:-} == 1 ]]; then
  export R3B_MATCH_NODE="$name-worker" R3B_OTHER_NODE="$name"
  node_flags=(--node-label codename.example/test-placement=other --kube-controller-manager-arg=node-cidr-mask-size-ipv4=25
    --kube-controller-manager-arg=max-endpoints-per-slice=1)
fi
net=$(docker network create "${labels[@]}" "$name")
storage=()
if [[ -n ${CODENAME_K3S_TMPFS_BYTES:-} ]]; then
  [[ $CODENAME_K3S_TMPFS_BYTES =~ ^[1-9][0-9]*$ ]]
  storage=(--tmpfs "/var/lib/rancher/k3s:size=$CODENAME_K3S_TMPFS_BYTES,mode=0700")
fi
for target in /var/lib/cni /var/lib/kubelet /var/log /var/lib/rancher/k3s; do
  if [[ $target == /var/lib/rancher/k3s && -n ${CODENAME_K3S_TMPFS_BYTES:-} ]]; then continue; fi
  storage+=(--mount "type=volume,dst=$target$FIXTURE_VOLUME_LABELS")
done
ports=(-p 127.0.0.1::6443)
if [[ -n ${R3B_PREBUILT_TEST_DIR:-} ]]; then
  ports+=(-p 127.0.0.1::30443)
  if [[ "$profile" == gateway ]]; then ports+=(-p 127.0.0.1::30080 -p 127.0.0.1::30444); fi
fi
id=$(docker create --privileged --cgroupns private --name "$name" "${labels[@]}" --network "$net" \
  "${ports[@]}" "${storage[@]}" "${archive_mount[@]}" \
  "$k3s_image" server "${node_flags[@]}" \
  --disable=traefik,servicelb,gateway-api-crd,metrics-server,local-storage --disable-helm-controller \
  --node-name="$name" --tls-san="$name" --snapshotter="$snapshotter" --cluster-cidr="10.68.$subnet.0/24" \
  --service-cidr="10.69.$subnet.0/24" --cluster-dns="10.69.$subnet.10" --secrets-encryption)
volumes=$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$id")
docker start "$id" >/dev/null
listen=$(docker port "$id" 6443/tcp)
loopback_port() {
  local address
  address=$(docker port "$id" "$1/tcp")
  [[ $address =~ ^127\.0\.0\.1:([0-9]+)$ ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1]}"
}
if [[ -n ${R3B_PREBUILT_TEST_DIR:-} ]]; then
  R3B_NODEPORT_HTTPS=$(loopback_port 30443)
  export R3B_NODEPORT_HTTPS
  if [[ "$profile" == gateway ]]; then
    R3B_NODEPORT_HTTP=$(loopback_port 30080)
    R3B_NODEPORT_ALTERNATE=$(loopback_port 30444)
    export R3B_NODEPORT_HTTP R3B_NODEPORT_ALTERNATE
  fi
fi
printf '일회용 k3s 프로필=%s 실행=%s 네트워크=%s API=%s snapshotter=%s\n' \
  "$profile" "$name" "$net" "$listen" "$snapshotter"
export KUBECONFIG="$tmp/kubeconfig" R3B_DISPOSABLE_PROFILE=1
unset R3B_HOST_PROFILE R3B_SHARED_CERT_MANAGER R3B_INVENTORY_NODE R3B_INVENTORY_AGENT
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
start_agent() {
  local node_name=$1
  shift
  docker exec "$id" cat /var/lib/rancher/k3s/server/node-token > "$tmp/node-token"
  agent=$(docker create --privileged --cgroupns private --name "$node_name" "${labels[@]}" --network "$net" "${storage[@]}" \
    --mount "type=bind,src=$tmp/node-token,dst=/run/k3s-token,readonly" -e K3S_TOKEN_FILE=/run/k3s-token \
    "$k3s_image" agent --server="https://$name:6443" --node-name="$node_name" --snapshotter="$snapshotter" "$@")
  volumes+=" $(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$agent")"
  docker start "$agent" >/dev/null
}
if [[ "$profile" == inventory ]]; then
  start_agent "$name-agent"
  kubectl wait "node/$name-agent" --for=create --timeout=75s
  kubectl wait "node/$name-agent" --for=condition=Ready --timeout=75s
  kubectl label "node/$name" codename.example/placement-inventory=east
  (
    cd ../../..
    R3B_INVENTORY_NODE="$name" R3B_INVENTORY_AGENT="$name-agent" \
      go test -tags=integration,k3s_inventory -p 4 -count=1 -timeout=30s -v \
      -run '^TestNodeInventoryOnK3s$' ./test/integration/kubernetes
  )
  exit
fi
if [[ -n "$archives" ]]; then
  platform=$(kubectl get "node/$name" -o jsonpath='{.status.nodeInfo.operatingSystem}/{.status.nodeInfo.architecture}')
  import_flags=(--local --platform "$platform" --snapshotter "$snapshotter")
  if [[ "$snapshotter" == overlayfs ]]; then import_flags+=(--no-unpack); fi
  for archive in "${files[@]}"; do
    printf 'k3s OCI 아카이브 불러오기 %s\n' "${archive##*/}"
    docker exec "$id" /bin/ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io \
      images import "${import_flags[@]}" "$archive_path/${archive##*/}"
  done
  if [[ ${CN_PERF_K3S:-} == 1 ]]; then
    repo=${CN_PERF_K3S_IMAGE:?}
    digest=${CN_PERF_K3S_DIGEST:?}
    [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
    ctr=(docker exec "$id" /bin/ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io)
    "${ctr[@]}" images ls "name==$repo:fixture" | awk -v ref="$repo:fixture" -v digest="$digest" '
      $1 == ref && $3 == digest { found++ }
      END { exit found != 1 }'
    "${ctr[@]}" images tag "$repo:fixture" "$repo@$digest"
  fi
  exec {archive_lock}>&-
fi
if ! kubectl wait -n kube-system deployment/coredns --for=create --timeout=180s ||
   ! kubectl rollout status -n kube-system deployment/coredns --timeout=180s; then
  kubectl -n kube-system --request-timeout=5s get pods,events >&2 || true
  exit 1
fi
for ((attempt=0; attempt<30; attempt++)); do
  if encryption=$(docker exec "$id" k3s secrets-encrypt status 2>&1) &&
    grep -Fx 'Encryption Status: Enabled' <<< "$encryption"; then break; fi
  sleep 1
done
if (( attempt == 30 )); then
  printf '%s\n' "$encryption" >&2
  docker logs "$id" 2>&1 | grep -F 'secret-encrypt error ID' | tail -5 >&2 || true
  exit 1
fi
export R3B_ENCRYPTION_VERIFIED=1
if [[ ${R3B_NODE_LABEL_LAB:-} == 1 ]]; then
  start_agent "$R3B_MATCH_NODE" --node-label codename.example/test-placement=workload
  for ((attempt=0; attempt<90; attempt++)); do
    if kubectl get node "$R3B_MATCH_NODE" -o name 2>/dev/null; then break; fi
    sleep 1
  done
  if (( attempt == 90 )); then
    printf 'k3s 에이전트 노드 등록 시간이 초과됐습니다. %s\n' "$R3B_MATCH_NODE" >&2
    docker inspect --format 'running={{.State.Running}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}}' "$agent" >&2 || true
    docker exec "$agent" stat -f -c '%T' /var/lib/rancher/k3s >&2 || true
    exit 1
  fi
  kubectl wait "node/$R3B_MATCH_NODE" --for=condition=Ready --timeout=90s
  for ((attempt=0; attempt<30; attempt++)); do
    if docker exec "$agent" test -s /run/flannel/subnet.env; then break; fi
    sleep 1
  done
  if (( attempt == 30 )); then
    printf 'k3s 에이전트 Flannel 준비 시간이 초과됐습니다. %s\n' "$R3B_MATCH_NODE" >&2
    exit 1
  fi
  kubectl label "node/$name" codename.example/placement-inventory=east
  export R3B_INVENTORY_NODE="$name" R3B_INVENTORY_AGENT="$R3B_MATCH_NODE"
fi
if [[ -n ${R3B_REVISION_FIXTURE_ARCHIVE:-} ]]; then
  read -r build fixture_tag digest < <(awk -F '|' '$1 == "fixture-image" && $2 == "codename-revision-fixture-v1" {print $2, $3, $4}' ../../../tools/versions.lock)
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
  for node in "$id" ${agent:+"$agent"}; do
    containerd=(docker exec "$node" /bin/ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io images)
    docker exec -i "$node" /bin/ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io \
      images import --local --platform linux/amd64 --snapshotter "$snapshotter" - < "$R3B_REVISION_FIXTURE_ARCHIVE"
    observed=$("${containerd[@]}" list | awk -v image="$fixture_tag" '$1 == image {print $3}')
    [[ "$observed" == "$digest" ]]
    "${containerd[@]}" tag "$fixture_tag" "${fixture_tag%:*}@$digest"
  done
  export R3B_RUNTIME_FIXTURE="$build ${fixture_tag%:*} $digest"
fi
if [[ "$profile" == ingress ]]; then
  ./profile.sh ingress
  exit
fi
smoke_flags=(-race)
if [[ -n ${R3B_TEST_RUN:-} ]]; then smoke_flags=(); fi
if [[ ${CN_PERF_K3S:-} != 1 ]]; then
(
  cd ../../..
  export CODENAME_TEST_K3S=1 CODENAME_K3S_FIXTURE_CONFIG="$KUBECONFIG"
  if [[ -n ${R3B_PREBUILT_TEST_DIR:-} ]]; then
    cd internal/testkit
    go tool test2json -t -p github.com/codename-dev/codename/internal/testkit \
      "$R3B_PREBUILT_TEST_DIR/testkit.test" -test.v=test2json -test.count=1 -test.timeout=90s \
      -test.run '^TestK3s_NamespaceBoundary$'
  else
    go test -tags=integration -p 4 "${smoke_flags[@]}" -count=1 -timeout=90s -v \
      -run '^TestK3s_NamespaceBoundary$' ./internal/testkit
  fi
)
fi
IFS='|' read -r _ _ R3B_GATEWAY_VERSION _ gateway_digest < <(
  awk -F '|' '$1 == "artifact" && $2 == "gateway-api" { print }' ../../../tools/versions.lock
)
export R3B_GATEWAY_VERSION
curl -fsSL "https://github.com/kubernetes-sigs/gateway-api/releases/download/$R3B_GATEWAY_VERSION/standard-install.yaml" -o "$tmp/gateway.yaml"
printf '%s  %s\n' "${gateway_digest#sha256:}" "$tmp/gateway.yaml" | sha256sum --check
kubectl create -f "$tmp/gateway.yaml"
resources=$(kubectl get -f "$tmp/gateway.yaml" -o name)
mapfile -t crds < <(grep '^customresourcedefinition\.' <<< "$resources")
kubectl wait --for=condition=Established --timeout=90s "${crds[@]}"
./profile.sh gateway
