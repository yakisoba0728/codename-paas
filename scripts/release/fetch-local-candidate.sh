#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 5 || ! $1 =~ ^127\.0\.0\.1:[1-9][0-9]{0,4}/codename/install@sha256:[a-f0-9]{64}$ || ! $2 =~ ^[a-f0-9]{40}$ ]]; then
    printf '%s\n' '사용법: fetch-local-candidate.sh PACKAGE_OCI SHA DIRECTORY COSIGN TRUSTED_PUB' >&2
    exit 2
fi
reference=$1
sha=$2
out=$(realpath -m -- "$3")
cosign=$(realpath -- "$4")
key=$(realpath -- "$5")
verifier=$(dirname -- "$(realpath -- "$0")")/verify-local-candidate.sh
[[ ! -e "$out" ]]
mkdir -p -- "$(dirname -- "$out")"
staging=$(mktemp -d "$(dirname -- "$out")/.candidate-fetch.XXXXXXXX")
trap 'rm -rf -- "$staging"' EXIT
unset COSIGN_REPOSITORY
export NO_PROXY="127.0.0.1,${NO_PROXY:-}" no_proxy="127.0.0.1,${no_proxy:-}"

"$cosign" verify --key "$key" --insecure-ignore-tlog --allow-http-registry -a "source=$sha" "$reference"
registry=${reference%%/*}
origin="http://$registry/v2/codename/install"
manifest=${reference##*@}
curl -fsS --max-time 60 -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    "$origin/manifests/$manifest" -o "$staging/manifest.json"
printf '%s  %s\n' "${manifest#sha256:}" "$staging/manifest.json" | sha256sum --strict --check
blob=$(python3 -I - "$staging/manifest.json" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    layers = json.load(stream)["layers"]
if (len(layers) != 1 or layers[0]["mediaType"] != "application/vnd.codename.local-candidate.v1.tar+gzip"
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", layers[0]["digest"])):
    raise SystemExit("OCI 설치 패키지 계층이 올바르지 않습니다.")
print(layers[0]["digest"])
PY
)
curl -fsS --max-time 180 "$origin/blobs/$blob" -o "$staging/candidate.tar.gz"
printf '%s  %s\n' "${blob#sha256:}" "$staging/candidate.tar.gz" | sha256sum --strict --check
mkdir -- "$staging/bundle"
tar --no-same-owner --no-same-permissions -xzf "$staging/candidate.tar.gz" -C "$staging/bundle"
"$verifier" "$staging/bundle" "$sha" "$cosign" "$key"
mv -T -- "$staging/bundle" "$out"
