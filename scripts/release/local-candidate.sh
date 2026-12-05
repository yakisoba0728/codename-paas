#!/usr/bin/env bash
set -euo pipefail
umask 077
export -n COSIGN_PASSWORD

fail() { printf '%s\n' "$*" >&2; exit 1; }

cd -- "$(dirname -- "$0")/../.."
repo=$PWD
[[ $# == 1 && $1 =~ ^[a-f0-9]{40}$ ]] || fail '40자리 커밋 SHA가 필요합니다.'
sha=$(git rev-parse --verify "$1^{commit}")
[[ $sha == "$1" ]] || fail '입력은 커밋 객체의 SHA여야 합니다.'
export GOWORK=off GOTOOLCHAIN=local GOENV=off GOFLAGS='' CGO_ENABLED=0 GOCACHE
GOCACHE=$(go env GOCACHE)
[[ $(go env GOHOSTOS)/$(go env GOHOSTARCH) == linux/amd64 ]] || fail 'Linux amd64 호스트가 필요합니다.'
unset COSIGN_REPOSITORY COSIGN_DOCKER_MEDIA_TYPES
export SYFT_CHECK_FOR_APP_UPDATE=false

key=$(realpath -- "${CANDIDATE_KEY:?로컬 cosign 키 파일을 지정하세요.}")
public_key=$(realpath -- "${CANDIDATE_PUBLIC_KEY:?별도 로컬 cosign 공개 키 파일을 지정하세요.}")
[[ -f $key && -f $public_key ]] || fail '로컬 cosign 키 파일을 확인하세요.'
port=${CANDIDATE_REGISTRY_PORT:-32500}
if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
    fail '유효한 로컬 저장소 포트가 필요합니다.'
fi
address="127.0.0.1:$port"
docker_endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
[[ $docker_endpoint == unix:///* ]] || fail '이 호스트의 Docker Unix 소켓이 필요합니다.'

out=$(realpath -m -- "${CANDIDATE_OUT:-dist/local-candidate/$sha}")
[[ ! -e $out ]] || fail "이미 존재하는 출력 경로입니다. $out"
mkdir -p -- "$(dirname -- "$out")"
staging=$(mktemp -d "$(dirname -- "$out")/.candidate.XXXXXXXX")
registry_id=
cleanup() {
    if [[ -n $registry_id ]]; then
        docker rm -fv "$registry_id" >/dev/null
    fi
    rm -rf -- "$staging"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
disk_check() {
    local available_kib
    available_kib=$(df -Pk -- "$1" | awk 'NR == 2 {print $4}')
    (( available_kib >= 20971520 )) || fail "디스크 여유가 20 GiB 미만입니다. $1"
}
disk_check "$staging"
disk_check "$GOCACHE"
disk_check "$(dirname -- "$(docker info --format '{{.DockerRootDir}}')")"

source="$staging/source"
bundle="$staging/bundle"
mkdir -p -- "$source/bin" "$bundle/linux-amd64" "$bundle/sbom" "$repo/bin/tools"
git archive "$sha" | tar -x -C "$source"
ln -s -- "$repo/bin/tools" "$source/bin/tools"
cd -- "$source"
compiler=$(scripts/ci/go-toolchain)
[[ $(go env GOVERSION) == "$compiler" ]] || fail "고정 Go 버전이 필요합니다. $compiler"
cosign=$(scripts/ci/install-tool cosign)
syft=$(scripts/ci/install-tool syft)
sign() {
    if [[ -v COSIGN_PASSWORD ]]; then
        COSIGN_PASSWORD=$COSIGN_PASSWORD "$cosign" "$@"
    else
        "$cosign" "$@"
    fi
}

go mod verify >&2
for binary in codename codename-server codename-agent; do
    GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -mod=readonly -trimpath -buildvcs=false \
        -o "$bundle/linux-amd64/$binary" "./cmd/$binary"
    "$syft" scan "file:$bundle/linux-amd64/$binary" --quiet --source-name "$binary" \
        --source-version "$sha" -o "spdx-json=$bundle/sbom/$binary.spdx.json"
done
GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -mod=readonly -trimpath -buildvcs=false -o "$staging/connector-image" ./scripts/release/connector-image.go
printf '%s\n' "$sha" > "$bundle/SOURCE_COMMIT"
cp -- RELEASE tools/versions.lock "$bundle/"
cp -R -- deploy "$bundle/"
cp -- "$public_key" "$bundle/cosign.pub"

image_pin() {
    awk -F '|' -v name="$1" -v column="$2" \
        '$1 == "image" && $2 == name && $column ~ /^sha256:[a-f0-9]+$/ {
            print $3 "@" $column; found++
        } END { exit found != 1 }' tools/versions.lock
}
registry_image=$(image_pin registry 4)
base=$(image_pin busybox 5)
registry_id=$(docker run -d --network host --label "codename.local-candidate=$sha" \
    --env "REGISTRY_HTTP_ADDR=$address" --env REGISTRY_HTTP_DEBUG_ADDR=127.0.0.1:0 "$registry_image")
for _ in {1..30}; do
    if curl --noproxy '*' -fsS --max-time 1 "http://$address/v2/" >/dev/null 2>&1; then
        break
    fi
    if [[ $(docker inspect --format '{{.State.Running}}' "$registry_id") != true ]]; then
        docker logs "$registry_id" >&2
        fail '로컬 OCI 저장소 기동 실패'
    fi
    sleep 1
done
[[ $(docker inspect --format '{{.State.Running}}' "$registry_id") == true ]]
curl --noproxy '*' -fsS --max-time 2 "http://$address/v2/" >/dev/null

export NO_PROXY="127.0.0.1,${NO_PROXY:-}" no_proxy="127.0.0.1,${no_proxy:-}"
image="$address/codename/connector"
digests=$("$staging/connector-image" "$base" "$image:$sha" \
    "$bundle/linux-amd64/codename-agent" "$staging/agent.tar" "$bundle/oci")
IFS=$'\t' read -r index_digest manifest_digest <<< "$digests"
mkdir -- "$bundle/signatures"
for digest in "$index_digest" "$manifest_digest"; do
    [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]]
    sign sign --key "$key" --use-signing-config=false --tlog-upload=false --yes \
        --allow-http-registry --registry-referrers-mode=legacy -a "source=$sha" "$image@$digest"
    "$cosign" verify --key "$public_key" --insecure-ignore-tlog --allow-http-registry \
        -a "source=$sha" "$image@$digest" >&2
    "$cosign" download signature --allow-http-registry "$image@$digest" > "$bundle/signatures/${digest#sha256:}.json"
done
"$syft" scan "oci-dir:$bundle/oci" --quiet --source-name codename-connector \
    --source-version "$manifest_digest" -o "spdx-json=$bundle/sbom/codename-connector.spdx.json"
printf 'platform\tartifact\tdigest\n' > "$bundle/BOM.tsv"
for binary in "$bundle"/linux-amd64/*; do
    read -r digest _ < <(sha256sum -- "$binary")
    printf 'linux/amd64\t%s\tsha256:%s\n' "${binary##*/}" "$digest" >> "$bundle/BOM.tsv"
done
printf 'index\tcodename/connector\t%s\nlinux/amd64\tcodename/connector\t%s\n' \
    "$index_digest" "$manifest_digest" >> "$bundle/BOM.tsv"

printf '%s\n' "$image@$index_digest" > "$bundle/CONNECTOR_IMAGE"
cd -- "$bundle"
sign_bundle() {
    find . -type f ! -path ./SHA256SUMS ! -path ./SHA256SUMS.sigstore.json -printf '%P\0' |
        LC_ALL=C sort -z | xargs -0 -r sha256sum -- > SHA256SUMS
    sign sign-blob --key "$key" --use-signing-config=false --tlog-upload=false --yes \
        --bundle "$staging/SHA256SUMS.sigstore.json" SHA256SUMS
    mv -f -- "$staging/SHA256SUMS.sigstore.json" SHA256SUMS.sigstore.json
}
sign_bundle
"$source/scripts/release/verify-local-candidate.sh" "$bundle" "$sha" "$cosign" "$public_key" >&2

# Publish a transport copy of the complete signed installation package.
package="$staging/candidate-linux-amd64.tar.gz"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$package" .
package_repo="$address/codename/install"
package_ref=$("$cosign" upload blob --allow-http-registry \
    --ct application/vnd.codename.local-candidate.v1.tar+gzip \
    -f "$package:linux/amd64" "$package_repo:$sha")
[[ ${package_ref%@*} == "$package_repo" && ${package_ref##*@} =~ ^sha256:[a-f0-9]{64}$ ]]
sign sign --key "$key" --use-signing-config=false --tlog-upload=false --yes \
    --allow-http-registry --registry-referrers-mode=legacy -a "source=$sha" "$package_ref"
"$cosign" verify --key "$public_key" --insecure-ignore-tlog --allow-http-registry \
    -a "source=$sha" "$package_ref" >&2
printf '%s\n' "$package_ref" > PACKAGE_OCI
read -r package_digest _ < <(sha256sum -- "$package")
printf 'sha256:%s\n' "$package_digest" > PACKAGE_BLOB_DIGEST
"$cosign" download signature --allow-http-registry "$package_ref" > PACKAGE_OCI_SIGNATURE.json

{
    cat <<'VERIFY'
set -euo pipefail
: "${COSIGN:?cosign 실행 파일 경로를 지정하세요.}"
: "${TRUSTED_PUB:?신뢰한 공개 키 파일 경로를 지정하세요.}"
unset COSIGN_REPOSITORY
export NO_PROXY="127.0.0.1,${NO_PROXY:-}" no_proxy="127.0.0.1,${no_proxy:-}"
VERIFY
    # Embed the standalone verifier so both entry points enforce the same bundle checks.
    # shellcheck disable=SC2016
    printf '(\nset -- . %q "$COSIGN" "$TRUSTED_PUB"\n' "$sha"
    cat -- "$source/scripts/release/verify-local-candidate.sh"
    printf ')\n'
    for target in "$image@$index_digest" "$image@$manifest_digest" "$package_ref"; do
        # The verifier resolves its trust inputs when run.
        # shellcheck disable=SC2016
        printf '%s -a source=%q %q\n'  \
            '"$COSIGN" verify --insecure-ignore-tlog --allow-http-registry --key "$TRUSTED_PUB"' "$sha" "$target"
    done
} > VERIFY.txt
printf '%s\n' "$registry_id" > REGISTRY_ID
# The transport archive was sealed before its digest and reference were written.
# Sign the directory again to cover those files and the local verification instructions.
sign_bundle
"$source/scripts/release/verify-local-candidate.sh" "$bundle" "$sha" "$cosign" "$public_key" >&2
cd -- "$repo"
mv -T -- "$bundle" "$out"
registry_id=
printf '%s\n' "$out"
