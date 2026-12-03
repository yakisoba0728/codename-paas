# The caller supplies digest-pinned references for both bases.
ARG RUNQUILL_BASE
ARG GO_BASE
FROM ${GO_BASE} AS go
FROM ${RUNQUILL_BASE}

USER root
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        make gcc libc6-dev python3 git util-linux iproute2 procps time curl openssl jq ripgrep \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /opt/codename-ci/go
ENV PATH="/opt/codename-ci/go/bin:${PATH}"
COPY --chown=1001:1001 go.mod go.sum /opt/codename-ci/source/
COPY --chown=1001:1001 tools/versions.lock /opt/codename-ci/source/tools/
COPY --chown=1001:1001 scripts/ci/go-toolchain scripts/ci/install-tool scripts/ci/prepare-runner /opt/codename-ci/source/scripts/ci/
RUN runuser -u runner -- /opt/codename-ci/source/scripts/ci/prepare-runner tools \
    && mv /opt/codename-ci/source/bin/tools /opt/codename-ci/tools \
    && chown -R root:root /opt/codename-ci/tools \
    && chmod -R a-w /opt/codename-ci/tools \
    && rm -rf /opt/codename-ci/source
