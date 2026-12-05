# shellcheck shell=bash

fixture_labels() {
    local label
    FIXTURE_LABELS=(
        codename.example/fixture-project=codename-paas
        "codename.example/fixture-owner-pid=$$"
        "codename.example/fixture-created-at=$(date +%s)"
        "codename.example/fixture-pid-namespace=$(readlink /proc/self/ns/pid)"
    )
    FIXTURE_LABEL_ARGS=()
    FIXTURE_VOLUME_LABELS=
    for label in "${FIXTURE_LABELS[@]}"; do
        FIXTURE_LABEL_ARGS+=(--label "$label")
        FIXTURE_VOLUME_LABELS+=",volume-label=$label"
    done
}

require_local_docker() {
    if [[ ${DOCKER_HOST:-unix:///var/run/docker.sock} != unix:///var/run/docker.sock ||
          $(docker context inspect --format '{{.Endpoints.docker.Host}}') != unix:///var/run/docker.sock ]]; then
        printf '현재 호스트의 기본 Docker 소켓을 사용하세요.\n' >&2
        return 1
    fi
}
