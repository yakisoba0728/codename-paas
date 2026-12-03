# The caller supplies digest-pinned references for both bases.
ARG RUNQUILL_BASE
ARG GO_BASE
FROM ${GO_BASE} AS go
FROM ${RUNQUILL_BASE} AS prepared

USER root
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        make gcc libc6-dev python3 python3-yaml git util-linux iproute2 procps time curl openssl jq ripgrep \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /opt/codename-ci/go
ENV PATH="/opt/codename-ci/go/bin:${PATH}"
COPY --chown=1001:1001 go.mod go.sum /opt/codename-ci/source/
COPY --chown=1001:1001 tools/versions.lock tools/runner-tool-releases.lock /opt/codename-ci/source/tools/
COPY --chown=1001:1001 scripts/ci/go-toolchain scripts/ci/install-tool scripts/ci/prepare-runner /opt/codename-ci/source/scripts/ci/
RUN chown runner:runner /opt/codename-ci/source \
    && runuser -u runner -- /opt/codename-ci/source/scripts/ci/prepare-runner tools \
    && mv /opt/codename-ci/source/bin/tools /opt/codename-ci/tools \
    && chown -R root:root /opt/codename-ci/tools \
    && chmod -R a-w /opt/codename-ci/tools \
    && rm -rf /opt/codename-ci/source

FROM prepared AS cache-builder
ARG CI_WORKSPACE=/home/runner/_work/codename-paas/codename-paas
ENV GOMODCACHE=/opt/codename-ci/cache/modules \
    GOCACHE=/opt/codename-ci/cache/build \
    GOLANGCI_LINT_CACHE=/opt/codename-ci/cache/golangci \
    STATICCHECK_CACHE=/opt/codename-ci/cache/staticcheck \
    GOMAXPROCS=3
RUN install -d -o runner -g runner "$CI_WORKSPACE" /opt/codename-ci/cache
WORKDIR ${CI_WORKSPACE}
COPY --chown=1001:1001 . .
USER runner
RUN scripts/ci/prepare-runner go \
    && "$(scripts/ci/install-tool golangci-lint)" run --config .golangci.yml ./... \
    && "$(scripts/ci/install-tool staticcheck)" ./... \
    && sha256sum go.mod go.sum tools/versions.lock .golangci.yml > /opt/codename-ci/cache/inputs.sha256

FROM prepared AS cached-runner
ENV GOMODCACHE=/opt/codename-ci/cache/modules \
    GOCACHE=/opt/codename-ci/cache/build \
    GOLANGCI_LINT_CACHE=/opt/codename-ci/cache/golangci \
    STATICCHECK_CACHE=/opt/codename-ci/cache/staticcheck
COPY --from=cache-builder --chown=1001:1001 /opt/codename-ci/cache /opt/codename-ci/cache

FROM prepared AS runner
